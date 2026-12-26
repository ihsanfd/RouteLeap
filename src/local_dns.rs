// SPDX-License-Identifier: AGPL-3.0-only
//! Compare resolver configuration locally, without sending a query or logging addresses.
use std::io;
use windows_sys::Win32::{
    Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA},
    NetworkManagement::IpHelper::{GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH},
    Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6},
};

pub(crate) fn snapshot() -> io::Result<Vec<u8>> {
    let mut size = 16_384;
    for _ in 0..3 {
        if size > 1_048_576 {
            break;
        }
        let mut storage = vec![0u64; (size as usize).div_ceil(8)];
        let mut adapter = storage.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let result = unsafe {
            GetAdaptersAddresses(AF_UNSPEC.into(), 0, std::ptr::null(), adapter, &mut size)
        };
        match result {
            ERROR_BUFFER_OVERFLOW => continue,
            ERROR_NO_DATA => return Ok(Vec::new()),
            0 => (),
            other => return Err(io::Error::from_raw_os_error(other as i32)),
        }
        let mut adapters = Vec::new();
        // GetAdaptersAddresses owns the entire linked list in storage. Preserve
        // server order per interface; ignore changes in enumeration order.
        while let Some(row) = unsafe { adapter.as_ref() } {
            let mut record = unsafe { row.Luid.Value }.to_ne_bytes().to_vec();
            let mut dns = row.FirstDnsServerAddress;
            while let Some(server) = unsafe { dns.as_ref() } {
                let sa = server.Address.lpSockaddr;
                let len = usize::try_from(server.Address.iSockaddrLength).unwrap_or(0);
                if sa.is_null() || len < 2 {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                match unsafe { (*sa).sa_family } {
                    AF_INET if len >= size_of::<SOCKADDR_IN>() => {
                        record.push(4);
                        record.extend(
                            unsafe { (*sa.cast::<SOCKADDR_IN>()).sin_addr.S_un.S_addr }
                                .to_ne_bytes(),
                        );
                    }
                    AF_INET6 if len >= size_of::<SOCKADDR_IN6>() => {
                        record.push(6);
                        record.extend(unsafe { (*sa.cast::<SOCKADDR_IN6>()).sin6_addr.u.Byte });
                    }
                    _ => return Err(io::ErrorKind::InvalidData.into()),
                }
                dns = server.Next;
            }
            if record.len() > 8 {
                record.push(0);
                adapters.push(record);
            }
            adapter = row.Next;
        }
        adapters.sort_unstable();
        return Ok(adapters.concat());
    }
    Err(io::ErrorKind::WouldBlock.into())
}
