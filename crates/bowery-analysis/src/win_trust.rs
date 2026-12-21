//! Offline Windows Authenticode and System Catalog (`.cat`) provenance
//! verification via `wintrust.dll`.
//!
//! # Zero-Egress Guarantee
//!
//! Every `WinVerifyTrust` call sets `WTD_CACHE_ONLY_URL_RETRIEVAL` and
//! `WTD_REVOCATION_CHECK_NONE` (`WTD_REVOKE_NONE`), forbidding `wintrust.dll`
//! from making outbound OCSP, CRL, or AIA network requests. Bowery agents must
//! never disclose investigated binaries to external infrastructure.
//!
//! # Why Both Embedded Authenticode AND System Catalogs Are Required
//!
//! Most core Windows system binaries (`cmd.exe`, `ping.exe`, `svchost.exe`,
//! `notepad.exe`) carry **no embedded Authenticode signature** in their PE
//! `IMAGE_DIRECTORY_ENTRY_SECURITY` slot — their digests live in signed `.cat`
//! files under `C:\Windows\System32\CatRoot`. Checking only embedded
//! Authenticode would misclassify Windows' own userland as `Unpackaged` and
//! drown operators in false first-exec alerts.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::fs::File;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::io::AsRawHandle as _;
use std::path::Path;
use std::ptr;

use crate::provenance::Provenance;

type Handle = *mut c_void;

const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;

const WTD_UI_NONE: u32 = 2;
const WTD_REVOKE_NONE: u32 = 0;
const WTD_CHOICE_FILE: u32 = 1;
const WTD_CHOICE_CATALOG: u32 = 2;
const WTD_STATEACTION_VERIFY: u32 = 1;
const WTD_STATEACTION_CLOSE: u32 = 2;
const WTD_REVOCATION_CHECK_NONE: u32 = 0x0000_0010;
const WTD_CACHE_ONLY_URL_RETRIEVAL: u32 = 0x0000_1000;

const TRUST_E_NOSIGNATURE: i32 = 0x800B_0100_u32.cast_signed();
const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = 0x800B_0003_u32.cast_signed();
const TRUST_E_PROVIDER_UNKNOWN: i32 = 0x800B_0001_u32.cast_signed();
const TRUST_E_BAD_DIGEST: i32 = 0x8009_6010_u32.cast_signed();

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

const WINTRUST_ACTION_GENERIC_VERIFY_V2: Guid = Guid {
    data1: 0x00AA_C56B,
    data2: 0xCD44,
    data3: 0x11D0,
    data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
};

#[repr(C)]
struct WinTrustFileInfo {
    cb_struct: u32,
    pcwsz_file_path: *const u16,
    h_file: Handle,
    pg_known_subject: *mut Guid,
}

#[repr(C)]
struct WinTrustCatalogInfo {
    cb_struct: u32,
    dw_catalog_version: u32,
    pcwsz_catalog_file_path: *const u16,
    pcwsz_member_tag: *const u16,
    pcwsz_member_file_path: *const u16,
    h_member_file: Handle,
    pb_calculated_file_hash: *mut u8,
    cb_calculated_file_hash: u32,
    pcatalog_context: *mut c_void,
    h_cat_admin: Handle,
}

#[repr(C)]
struct WinTrustData {
    cb_struct: u32,
    p_policy_callback_data: *mut c_void,
    p_sip_client_data: *mut c_void,
    dw_ui_choice: u32,
    fdw_revocation_checks: u32,
    dw_union_choice: u32,
    p_union: *mut c_void,
    dw_state_action: u32,
    h_wvt_state_data: Handle,
    pwsz_url_reference: *mut u16,
    dw_prov_flags: u32,
    dw_ui_context: u32,
    p_signature_settings: *mut c_void,
}

#[repr(C)]
struct CatalogInfo {
    cb_struct: u32,
    wsz_catalog_file: [u16; 260],
}

#[link(name = "wintrust")]
unsafe extern "system" {
    fn WinVerifyTrust(hwnd: Handle, pg_action_id: *mut Guid, p_wvt_data: *mut WinTrustData) -> i32;
    fn CryptCATAdminAcquireContext2(
        ph_cat_admin: *mut Handle,
        pg_subsystem: *const Guid,
        pwsz_hash_algorithm: *const u16,
        p_strong_hash_policy: *const c_void,
        dw_flags: u32,
    ) -> i32;
    fn CryptCATAdminReleaseContext(h_cat_admin: Handle, dw_flags: u32) -> i32;
    fn CryptCATAdminCalcHashFromFileHandle2(
        h_cat_admin: Handle,
        h_file: Handle,
        pcb_hash: *mut u32,
        pb_hash: *mut u8,
        dw_flags: u32,
    ) -> i32;
    fn CryptCATAdminEnumCatalogFromHash(
        h_cat_admin: Handle,
        pb_hash: *const u8,
        cb_hash: u32,
        dw_flags: u32,
        ph_prev_cat_info: *mut Handle,
    ) -> Handle;
    fn CryptCATAdminReleaseCatalogContext(
        h_cat_admin: Handle,
        h_cat_info: Handle,
        dw_flags: u32,
    ) -> i32;
    fn CryptCATCatalogInfoFromContext(
        h_cat_info: Handle,
        ps_cat_info: *mut CatalogInfo,
        dw_flags: u32,
    ) -> i32;
}

fn to_wide_nul(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

fn run_wvt_verify_and_close(mut wvt: WinTrustData) -> i32 {
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    wvt.dw_state_action = WTD_STATEACTION_VERIFY;
    // SAFETY: `wvt` and its referenced union struct live on the caller's stack across verify + close.
    let status = unsafe { WinVerifyTrust(INVALID_HANDLE_VALUE, &raw mut action, &raw mut wvt) };
    wvt.dw_state_action = WTD_STATEACTION_CLOSE;
    // SAFETY: Releases `h_wvt_state_data` allocated by `WTD_STATEACTION_VERIFY`.
    let _ = unsafe { WinVerifyTrust(INVALID_HANDLE_VALUE, &raw mut action, &raw mut wvt) };
    status
}

fn verify_embedded_authenticode(path_w: &[u16], file: &File) -> i32 {
    let mut file_info = WinTrustFileInfo {
        cb_struct: u32::try_from(std::mem::size_of::<WinTrustFileInfo>()).unwrap_or(32),
        pcwsz_file_path: path_w.as_ptr(),
        h_file: file.as_raw_handle(),
        pg_known_subject: ptr::null_mut(),
    };
    let wvt = WinTrustData {
        cb_struct: u32::try_from(std::mem::size_of::<WinTrustData>()).unwrap_or(88),
        p_policy_callback_data: ptr::null_mut(),
        p_sip_client_data: ptr::null_mut(),
        dw_ui_choice: WTD_UI_NONE,
        fdw_revocation_checks: WTD_REVOKE_NONE,
        dw_union_choice: WTD_CHOICE_FILE,
        p_union: (&raw mut file_info).cast::<c_void>(),
        dw_state_action: WTD_STATEACTION_VERIFY,
        h_wvt_state_data: ptr::null_mut(),
        pwsz_url_reference: ptr::null_mut(),
        dw_prov_flags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
        dw_ui_context: 0,
        p_signature_settings: ptr::null_mut(),
    };
    run_wvt_verify_and_close(wvt)
}

struct CatAdminGuard(Handle);
impl Drop for CatAdminGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` was acquired via `CryptCATAdminAcquireContext2`.
        unsafe {
            CryptCATAdminReleaseContext(self.0, 0);
        }
    }
}

fn verify_catalog_with_alg(path_w: &[u16], file: &File, alg_utf16: Option<&[u16]>) -> Option<i32> {
    let mut cat_admin: Handle = ptr::null_mut();
    let alg_ptr = alg_utf16.map_or(ptr::null(), <[u16]>::as_ptr);
    // SAFETY: Acquiring catalog admin handle for offline hash lookup.
    if unsafe {
        CryptCATAdminAcquireContext2(&raw mut cat_admin, ptr::null(), alg_ptr, ptr::null(), 0)
    } == 0
        || cat_admin.is_null()
    {
        return None;
    }
    let _admin_guard = CatAdminGuard(cat_admin);

    let mut hash_len: u32 = 0;
    // SAFETY: Probing hash byte size for `file`.
    let _ = unsafe {
        CryptCATAdminCalcHashFromFileHandle2(
            cat_admin,
            file.as_raw_handle(),
            &raw mut hash_len,
            ptr::null_mut(),
            0,
        )
    };
    if hash_len == 0 || hash_len > 128 {
        return None;
    }
    let mut hash = vec![0u8; hash_len as usize];
    // SAFETY: `hash` has `hash_len` bytes.
    if unsafe {
        CryptCATAdminCalcHashFromFileHandle2(
            cat_admin,
            file.as_raw_handle(),
            &raw mut hash_len,
            hash.as_mut_ptr(),
            0,
        )
    } == 0
    {
        return None;
    }

    // SAFETY: Searching local `CatRoot` catalog index by calculated Authenticode file digest.
    let cat_ctx = unsafe {
        CryptCATAdminEnumCatalogFromHash(cat_admin, hash.as_ptr(), hash_len, 0, ptr::null_mut())
    };
    if cat_ctx.is_null() {
        return None;
    }

    let mut cat_info = CatalogInfo {
        cb_struct: u32::try_from(std::mem::size_of::<CatalogInfo>()).unwrap_or(524),
        wsz_catalog_file: [0u16; 260],
    };
    // SAFETY: `cat_ctx` is a valid catalog handle from `CryptCATAdminEnumCatalogFromHash`.
    let got_info = unsafe { CryptCATCatalogInfoFromContext(cat_ctx, &raw mut cat_info, 0) } != 0;

    let status = if got_info {
        let mut hex_tag: Vec<u16> = hash[..hash_len as usize]
            .iter()
            .flat_map(|b| format!("{b:02X}").encode_utf16().collect::<Vec<u16>>())
            .collect();
        hex_tag.push(0);

        let mut wvt_cat = WinTrustCatalogInfo {
            cb_struct: u32::try_from(std::mem::size_of::<WinTrustCatalogInfo>()).unwrap_or(72),
            dw_catalog_version: 0,
            pcwsz_catalog_file_path: cat_info.wsz_catalog_file.as_ptr(),
            pcwsz_member_tag: hex_tag.as_ptr(),
            pcwsz_member_file_path: path_w.as_ptr(),
            h_member_file: file.as_raw_handle(),
            pb_calculated_file_hash: hash.as_mut_ptr(),
            cb_calculated_file_hash: hash_len,
            pcatalog_context: ptr::null_mut(),
            h_cat_admin: cat_admin,
        };
        let wvt = WinTrustData {
            cb_struct: u32::try_from(std::mem::size_of::<WinTrustData>()).unwrap_or(88),
            p_policy_callback_data: ptr::null_mut(),
            p_sip_client_data: ptr::null_mut(),
            dw_ui_choice: WTD_UI_NONE,
            fdw_revocation_checks: WTD_REVOKE_NONE,
            dw_union_choice: WTD_CHOICE_CATALOG,
            p_union: (&raw mut wvt_cat).cast::<c_void>(),
            dw_state_action: WTD_STATEACTION_VERIFY,
            h_wvt_state_data: ptr::null_mut(),
            pwsz_url_reference: ptr::null_mut(),
            dw_prov_flags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
            dw_ui_context: 0,
            p_signature_settings: ptr::null_mut(),
        };
        Some(run_wvt_verify_and_close(wvt))
    } else {
        None
    };

    // SAFETY: Releasing `cat_ctx` before `_admin_guard` drops `cat_admin`.
    unsafe {
        CryptCATAdminReleaseCatalogContext(cat_admin, cat_ctx, 0);
    }
    status
}

/// Classify a Windows PE executable/DLL offline via Authenticode and System
/// Catalogs.
#[must_use]
pub fn classify_windows_binary(path: &Path) -> Provenance {
    let Ok(file) = File::open(path) else {
        return Provenance::Unknown;
    };
    let path_w = to_wide_nul(path);
    let embedded = verify_embedded_authenticode(&path_w, &file);
    if embedded == 0 {
        return Provenance::PackagedIntact;
    }
    if embedded == TRUST_E_BAD_DIGEST {
        return Provenance::PackagedModified;
    }
    if matches!(
        embedded,
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN
    ) {
        let sha256_w: [u16; 7] = [
            u16::from(b'S'),
            u16::from(b'H'),
            u16::from(b'A'),
            u16::from(b'2'),
            u16::from(b'5'),
            u16::from(b'6'),
            0,
        ];
        for alg in [Some(&sha256_w[..]), None] {
            if let Some(cat_status) = verify_catalog_with_alg(&path_w, &file, alg) {
                if cat_status == 0 {
                    return Provenance::PackagedIntact;
                }
                if cat_status == TRUST_E_BAD_DIGEST {
                    return Provenance::PackagedModified;
                }
            }
        }
    }
    Provenance::Unpackaged
}

/// Derive a stable cross-architecture Windows software identity for a trusted
/// signed binary (e.g. `"microsoft-windows"` for OS binaries under
/// `%SystemRoot%`, or the normalized application directory/stem under
/// `Program Files`).
#[must_use]
pub fn windows_package_name_for_trusted_path(path: &Path) -> Option<String> {
    if classify_windows_binary(path) != Provenance::PackagedIntact {
        return None;
    }
    let lower = path
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    if lower.contains("\\windows\\") {
        return Some("microsoft-windows".into());
    }
    if let Some(rest) = lower
        .split("\\program files (x86)\\")
        .nth(1)
        .or_else(|| lower.split("\\program files\\").nth(1))
        && let Some(app_dir) = rest.split('\\').next()
        && !app_dir.is_empty()
    {
        return Some(app_dir.to_string());
    }
    path.file_stem()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_system32_cmd_exe_is_packaged_intact_via_catalog_or_authenticode() {
        let sys_root = std::env::var_os("SystemRoot").map_or_else(
            || std::path::PathBuf::from(r"C:\Windows"),
            std::path::PathBuf::from,
        );
        let cmd = sys_root.join("System32").join("cmd.exe");
        assert_eq!(
            classify_windows_binary(&cmd),
            Provenance::PackagedIntact,
            "stock Windows cmd.exe must verify offline as PackagedIntact"
        );
        assert_eq!(
            windows_package_name_for_trusted_path(&cmd).as_deref(),
            Some("microsoft-windows")
        );
    }

    #[test]
    fn unsigned_temp_binary_is_unpackaged() {
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("dropper.exe");
        std::fs::write(&fake, b"MZ-not-signed-at-all-payload").unwrap();
        assert_eq!(classify_windows_binary(&fake), Provenance::Unpackaged);
        assert_eq!(windows_package_name_for_trusted_path(&fake), None);
    }

    #[test]
    fn tampering_with_an_embedded_signed_pe_yields_packaged_modified() {
        let sys_root = std::env::var_os("SystemRoot").map_or_else(
            || std::path::PathBuf::from(r"C:\Windows"),
            std::path::PathBuf::from,
        );
        // Find an embedded-Authenticode-signed binary in System32 (e.g. explorer.exe / powershell.exe).
        let candidates = [
            sys_root.join("explorer.exe"),
            sys_root
                .join("System32")
                .join("WindowsPowerShell")
                .join("v1.0")
                .join("powershell.exe"),
            sys_root.join("System32").join("notepad.exe"),
        ];
        let Some(src) = candidates.iter().find(|p| {
            p.is_file() && {
                File::open(p)
                    .ok()
                    .is_some_and(|f| verify_embedded_authenticode(&to_wide_nul(p), &f) == 0)
            }
        }) else {
            return;
        };

        let mut bytes = std::fs::read(src).unwrap();
        // Flip a byte in the middle of the PE body (outside DOS/PE headers & trailing PKCS#7 cert table)
        // so the Authenticode struct stays parseable while its digest check fails (`TRUST_E_BAD_DIGEST`).
        let mid = bytes.len() / 3;
        bytes[mid] ^= 0xFF;

        let dir = tempfile::tempdir().unwrap();
        let tampered = dir.path().join("tampered.exe");
        std::fs::write(&tampered, &bytes).unwrap();
        assert_eq!(
            classify_windows_binary(&tampered),
            Provenance::PackagedModified,
            "a signed PE binary whose code bytes were modified must classify as PackagedModified"
        );
    }
}
