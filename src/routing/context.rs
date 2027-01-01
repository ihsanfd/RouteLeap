// SPDX-License-Identifier: AGPL-3.0-only
//! Per-session resolver policy. No adapter IDs, DNS suffixes or peers go to disk.
use std::{io, sync::RwLock};
use windows_sys::Win32::{
    Foundation::ERROR_BUFFER_OVERFLOW,
    NetworkManagement::{
        IpHelper::{GetAdaptersAddresses, GetNetworkConnectivityHint, IP_ADAPTER_ADDRESSES_LH},
        Ndis::IfOperStatusUp,
    },
    Networking::WinSock::{
        AF_UNSPEC, NL_NETWORK_CONNECTIVITY_HINT, NetworkConnectivityLevelHintInternetAccess,
    },
    System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegGetValueW},
};

static PERMISSION: RwLock<Option<Admission>> = RwLock::new(None);

struct Admission {
    scope: Scope,
    prior_routes: Option<(u64, u64)>,
}

impl Admission {
    fn route(&self, name: &str, current: impl FnOnce((u64, u64)) -> bool) -> bool {
        !self.scope.proxy
            && self.scope.public_name(name)
            && (self.scope.unrestricted || self.prior_routes.is_some_and(current))
    }
}

#[derive(PartialEq, Eq, Clone)]
pub(crate) struct Scope {
    suffixes: Vec<String>,
    unrestricted: bool,
    proxy: bool,
    profile: Option<std::time::SystemTime>,
}

fn proxy() -> bool {
    let key = windows_sys::w!(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
    let mut enabled = 0u32;
    let mut size = 4;
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            key,
            windows_sys::w!("ProxyEnable"),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut enabled as *mut u32).cast(),
            &mut size,
        )
    };
    if (status == 0 && enabled != 0) || !matches!(status, 0 | 2) {
        return true;
    }
    size = 0;
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            key,
            windows_sys::w!("AutoConfigURL"),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut size,
        )
    };
    (status == 0 && size > 2) || !matches!(status, 0 | 2)
}

impl Scope {
    pub(crate) fn sample(profile: bool) -> io::Result<Self> {
        let mut hint = NL_NETWORK_CONNECTIVITY_HINT::default();
        let proxy = proxy();
        let unrestricted = unsafe { GetNetworkConnectivityHint(&mut hint) } == 0
            && hint.ConnectivityLevel == NetworkConnectivityLevelHintInternetAccess
            && !proxy;
        let mut size = 16_384;
        for _ in 0..3 {
            if size > 1_048_576 {
                break;
            }
            let mut buf = vec![0u64; (size as usize).div_ceil(8)];
            let mut ptr = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
            let status = unsafe {
                GetAdaptersAddresses(AF_UNSPEC as u32, 0, std::ptr::null(), ptr, &mut size)
            };
            if status == ERROR_BUFFER_OVERFLOW {
                continue;
            }
            if status != 0 {
                return Err(io::Error::from_raw_os_error(status as i32));
            }
            let mut suffixes = Vec::new();
            while let Some(adapter) = unsafe { ptr.as_ref() } {
                ptr = adapter.Next;
                if adapter.OperStatus != IfOperStatusUp || adapter.DnsSuffix.is_null() {
                    continue;
                }
                // GetAdaptersAddresses returns a NUL-terminated suffix in buf.
                let mut n = 0;
                while n < 255 && unsafe { *adapter.DnsSuffix.add(n) } != 0 {
                    n += 1;
                }
                if n > 0 {
                    let units = unsafe { std::slice::from_raw_parts(adapter.DnsSuffix, n) };
                    suffixes.push(
                        String::from_utf16_lossy(units)
                            .trim_end_matches('.')
                            .to_ascii_lowercase(),
                    );
                }
            }
            suffixes.sort_unstable();
            suffixes.dedup();
            let profile = if profile {
                let root =
                    crate::paths::folder(&windows_sys::Win32::UI::Shell::FOLDERID_LocalAppData)?;
                Some(std::fs::symlink_metadata(root.join("RouteLeap/profiles.dat"))?.modified()?)
            } else {
                None
            };
            return Ok(Self {
                suffixes,
                unrestricted,
                proxy,
                profile,
            });
        }
        Err(io::ErrorKind::WouldBlock.into())
    }
    #[cfg(feature = "desktop")]
    pub(crate) fn comparison_key(&self, servers: &crate::tunnel::dns::physical::Servers) -> u64 {
        use std::hash::{BuildHasher, RandomState};
        static SALT: std::sync::LazyLock<RandomState> = std::sync::LazyLock::new(RandomState::new);
        // NCSI can change as a consequence of a failure, not a policy edit.
        SALT.hash_one((&self.suffixes, self.proxy, self.profile, servers))
    }

    pub(crate) fn same_policy(&self, other: &Self) -> bool {
        self.proxy == other.proxy && self.suffixes == other.suffixes && self.profile == other.profile
    }
    pub(crate) fn install(&self) {
        *PERMISSION.write().unwrap_or_else(|e| e.into_inner()) = Some(Admission {
            scope: self.clone(),
            prior_routes: None,
        });
    }
    fn continued(&self, previous: &Self, epoch: (u64, u64)) -> Admission {
        Admission {
            scope: self.clone(),
            prior_routes: (self.same_policy(previous)
                && previous.unrestricted
                && !previous.proxy
                && !self.unrestricted)
                .then_some(epoch),
        }
    }
    // Called only after the controller has rechecked the link and both
    // resolver lists. New learning and external probes still require NCSI.
    pub(crate) fn update_hint(&self, previous: &Self) {
        *PERMISSION.write().unwrap_or_else(|e| e.into_inner()) =
            Some(self.continued(previous, super::revisions()));
    }
    pub(crate) fn permits(&self, name: &str) -> bool {
        self.unrestricted && self.public_name(name)
    }

    fn public_name(&self, name: &str) -> bool {
        if !name.contains('.') || !crate::client_hello::valid_name(name.as_bytes()) {
            return false;
        }
        let local = |suffix: &str| {
            name == suffix
                || name
                    .strip_suffix(suffix)
                    .is_some_and(|part| part.ends_with('.'))
        };
        ![
            "arpa",
            "local",
            "home",
            "lan",
            "corp",
            "internal",
            "intranet",
            "localhost",
            "invalid",
            "test",
            "onion",
            "localdomain",
            "wpad",
        ]
        .iter()
        .any(|suffix| local(suffix))
            && !name.starts_with("wpad.")
            && !self.suffixes.iter().any(|suffix| local(suffix))
    }
}

// Existing physical DNS traffic remains observable during an NCSI outage.
// This classification never grants permission to start external probes.
pub(crate) fn observable(name: &str) -> bool {
    PERMISSION
        .read()
        .is_ok_and(|scope| scope.as_ref().is_some_and(|s| s.scope.public_name(name)))
}

pub(crate) fn external_allowed(name: &str) -> bool {
    PERMISSION
        .read()
        .is_ok_and(|scope| scope.as_ref().is_some_and(|s| s.scope.permits(name)))
}

pub(crate) fn route_allowed(name: &str) -> bool {
    PERMISSION.read().is_ok_and(|scope| {
        scope
            .as_ref()
            .is_some_and(|s| s.route(name, |epoch| super::continuing_route(name, epoch)))
    })
}
