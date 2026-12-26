// SPDX-License-Identifier: AGPL-3.0-only
//! Segment boundaries are stream offsets. Only the order in the send batch changes.
use super::Ip;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(in crate::automatic) enum Strategy {
    #[default]
    Ordered,
    #[cfg(all(windows, feature = "dev-live"))]
    Disorder,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::automatic) enum Layout {
    Two,
    Three,
    #[cfg(all(windows, feature = "dev-live"))]
    ReversePrefix,
    #[cfg(all(windows, feature = "dev-live"))]
    ReverseSni,
    #[cfg(all(windows, feature = "dev-live"))]
    ReverseThree,
}

impl Strategy {
    // Only the live START frame has a strategy bit. The host mask remains
    // independently validated after decoding; SELECT cannot change the plan.
    #[cfg(windows)]
    pub(in crate::automatic) fn encode(self, hosts: u8) -> u8 {
        match self {
            Self::Ordered => hosts,
            #[cfg(feature = "dev-live")]
            Self::Disorder => hosts | 0x80,
        }
    }

    #[cfg(windows)]
    pub(in crate::automatic) fn decode(mask: u8) -> (Self, u8) {
        #[cfg(feature = "dev-live")]
        if mask & 0x80 != 0 {
            return (Self::Disorder, mask & !0x80);
        }
        (Self::Ordered, mask)
    }

    pub(in crate::automatic) fn layouts(self) -> &'static [Layout] {
        match self {
            Self::Ordered => &[Layout::Two, Layout::Three],
            #[cfg(all(windows, feature = "dev-live"))]
            Self::Disorder => &[
                Layout::ReversePrefix,
                Layout::ReverseSni,
                Layout::ReverseThree,
            ],
        }
    }

    pub(super) fn next(self, previous: Option<Layout>) -> Option<Layout> {
        let steps = self.layouts();
        let index = match previous {
            None => 0,
            Some(layout) => steps.iter().position(|&step| step == layout)? + 1,
        };
        steps.get(index).copied()
    }
}

impl Layout {
    #[cfg(all(windows, feature = "dev-live"))]
    pub(in crate::automatic) fn label(self) -> &'static str {
        match self {
            Self::Two => "split2",
            Self::Three => "split3",
            Self::ReversePrefix => "disorder-2-offset2",
            Self::ReverseSni => "disorder-2-sni",
            Self::ReverseThree => "disorder-3-offset2-sni",
        }
    }

    // The final zero-length range is padding, never a packet.
    fn ranges(self, sni: usize, end: usize) -> [(usize, usize); 3] {
        match self {
            Self::Two => [(0, sni), (sni, end), (0, 0)],
            Self::Three => [(0, 3), (3, sni), (sni, end)],
            #[cfg(all(windows, feature = "dev-live"))]
            Self::ReversePrefix => [(2, end), (0, 2), (0, 0)],
            #[cfg(all(windows, feature = "dev-live"))]
            Self::ReverseSni => [(sni, end), (0, sni), (0, 0)],
            #[cfg(all(windows, feature = "dev-live"))]
            Self::ReverseThree => [(sni, end), (2, sni), (0, 2)],
        }
    }

    #[cfg(all(windows, feature = "dev-live"))]
    pub(in crate::automatic) fn count(self) -> usize {
        match self {
            Self::Three | Self::ReverseThree => 3,
            _ => 2,
        }
    }

    pub(super) fn segment(
        self,
        ip: &Ip<'_>,
        at: usize,
        seq: u32,
        out: &mut [u8],
    ) -> Option<[usize; 3]> {
        let prefix = ip.header + 20;
        let payload = &ip.packet[prefix..];
        let mut sizes = [0; 3];
        let mut offset = 0;
        for (i, (start, end)) in self.ranges(at, payload.len()).into_iter().enumerate() {
            if i == 2 && (start, end) == (0, 0) {
                break;
            }
            if start >= end || end > payload.len() {
                return None;
            }
            let len = prefix + end - start;
            let packet = out.get_mut(offset..offset + len)?;
            packet[..prefix].copy_from_slice(&ip.packet[..prefix]);
            packet[prefix..].copy_from_slice(&payload[start..end]);
            if ip.header == 20 {
                packet[2..4].copy_from_slice(&(len as u16).to_be_bytes());
            } else {
                packet[4..6].copy_from_slice(&((len - 40) as u16).to_be_bytes());
            }
            // Sequence and PSH follow the stream, never the transmission index.
            let tcp = &mut packet[ip.header..];
            tcp[4..8].copy_from_slice(&seq.wrapping_add(start as u32).to_be_bytes());
            if end != payload.len() {
                tcp[13] &= !0x08;
            }
            sizes[i] = len;
            offset += len;
        }
        Some(sizes)
    }
}
