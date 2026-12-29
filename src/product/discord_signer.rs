// SPDX-License-Identifier: AGPL-3.0-only
use std::{fs::File, os::windows::{ffi::OsStrExt, io::AsRawHandle}, path::Path};
use windows_sys::Win32::{
    Foundation::{HANDLE, INVALID_HANDLE_VALUE},
    Security::{Cryptography::{CERT_NAME_ATTR_TYPE, CertGetNameStringW, szOID_ORGANIZATION_NAME}, WinTrust::*},
};

// Read the organization on the leaf accepted by the trust provider, not a
// display name, PE version resource, or an unrelated embedded certificate.
fn discord_leaf(state: HANDLE) -> bool {
    unsafe {
        if state.is_null() { return false; }
        let data = WTHelperProvDataFromStateData(state);
        if data.is_null() { return false; }
        let signer = WTHelperGetProvSignerFromChain(data, 0, 0, 0);
        if signer.is_null() { return false; }
        let Some(leaf) = WTHelperGetProvCertFromChain(signer, 0).as_ref() else { return false };
        if leaf.pCert.is_null() { return false; }
        let mut name = [0u16; 128];
        let len = CertGetNameStringW(leaf.pCert, CERT_NAME_ATTR_TYPE, 0,
            szOID_ORGANIZATION_NAME.cast(), name.as_mut_ptr(), name.len() as u32) as usize;
        len > 1 && name[..len - 1].iter().copied().eq("Discord Inc.".encode_utf16())
    }
}

pub(super) fn signed_discord(file: &File, path: &Path) -> bool {
    let name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: name.as_ptr(), hFile: file.as_raw_handle(), ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE, dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut info }, dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_DISABLE_MD2_MD4
            | WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT, ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let accepted = unsafe { WinVerifyTrustEx(INVALID_HANDLE_VALUE, &mut action, &mut data) } == 0
        && discord_leaf(data.hWVTStateData);
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe { WinVerifyTrustEx(INVALID_HANDLE_VALUE, &mut action, &mut data) };
    accepted
}
