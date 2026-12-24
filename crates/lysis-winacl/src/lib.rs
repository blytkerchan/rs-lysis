//! The Windows half of the config file check in `lysis-cli`: the file's
//! access list may grant write access only to the current user, SYSTEM and
//! Administrators ("Configurable values" in `docs/design.md`).
//!
//! This is the only crate in the workspace with `unsafe` code: reading an
//! access list needs the Win32 security API, and the safe wrappers on
//! crates.io have had no release since 2021. Every `unsafe` block says why
//! it is sound. On other systems the crate is empty.

#![cfg(windows)]
#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]

use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
    DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation, GetTokenInformation,
    INHERIT_ONLY_ACE, IsWellKnownSid, PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER,
    TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
const SYSTEM_AUDIT_ACE_TYPE: u8 = 2;
const SYSTEM_ALARM_ACE_TYPE: u8 = 3;
/// Every right that lets someone change the file or who may.
const WRITE_RIGHTS: u32 = 0x0002 // FILE_WRITE_DATA
    | 0x0004 // FILE_APPEND_DATA
    | 0x0010 // FILE_WRITE_EA
    | 0x0100 // FILE_WRITE_ATTRIBUTES
    | 0x0001_0000 // DELETE
    | 0x0004_0000 // WRITE_DAC
    | 0x0008_0000 // WRITE_OWNER
    | 0x1000_0000 // GENERIC_ALL
    | 0x4000_0000; // GENERIC_WRITE

struct Local(*mut core::ffi::c_void);
impl Drop for Local {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: allocated by GetNamedSecurityInfoW with LocalAlloc.
            unsafe { LocalFree(self.0) };
        }
    }
}

struct Token(HANDLE);
impl Drop for Token {
    fn drop(&mut self) {
        // SAFETY: a handle from OpenProcessToken.
        unsafe { CloseHandle(self.0) };
    }
}

/// The current user's SID, in a buffer that holds it.
fn current_user() -> Result<Vec<u64>, String> {
    let mut h: HANDLE = ptr::null_mut();
    // SAFETY: valid out pointer; the pseudo handle needs no closing.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut h) } == 0 {
        return Err(format!(
            "can't read the current user: {}",
            std::io::Error::last_os_error()
        ));
    }
    let token = Token(h);
    let mut len = 0u32;
    // SAFETY: a size query with no buffer.
    unsafe { GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &raw mut len) };
    // A u64 buffer, so the TOKEN_USER at its start is aligned.
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    // SAFETY: the buffer holds at least `len` bytes.
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buf.as_mut_ptr().cast(),
            len,
            &raw mut len,
        )
    } == 0
    {
        return Err(format!(
            "can't read the current user: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(buf)
}

/// Check that only the current user, SYSTEM and Administrators can write
/// to the file at `path`.
///
/// # Errors
/// A message naming the file and what to change.
pub fn check(path: &Path) -> Result<(), String> {
    let shown = path.display();
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: a NUL-terminated path and valid out pointers.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut dacl,
            ptr::null_mut(),
            &raw mut sd,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!(
            "{shown}: can't read its access list: {}",
            std::io::Error::from_raw_os_error(rc.cast_signed())
        ));
    }
    let _sd = Local(sd);
    if dacl.is_null() {
        return Err(format!(
            "{shown}: it has no access list, so everyone can write to it; give only yourself write access"
        ));
    }
    let user_buf = current_user()?;
    // SAFETY: the buffer holds a TOKEN_USER.
    let user: PSID = unsafe { (*user_buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut info = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    // SAFETY: a valid ACL and a buffer of the right size.
    if unsafe {
        GetAclInformation(
            dacl,
            (&raw mut info).cast(),
            u32::try_from(size_of::<ACL_SIZE_INFORMATION>()).unwrap_or(u32::MAX),
            AclSizeInformation,
        )
    } == 0
    {
        return Err(format!("{shown}: can't read its access list"));
    }
    for i in 0..info.AceCount {
        let mut ace: *mut core::ffi::c_void = ptr::null_mut();
        // SAFETY: i is below the ACE count.
        if unsafe { GetAce(dacl, i, &raw mut ace) } == 0 {
            return Err(format!("{shown}: can't read its access list"));
        }
        // SAFETY: every ACE starts with an ACE_HEADER.
        let header = unsafe { *ace.cast::<ACE_HEADER>() };
        if u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0 {
            continue;
        }
        match header.AceType {
            ACCESS_DENIED_ACE_TYPE | SYSTEM_AUDIT_ACE_TYPE | SYSTEM_ALARM_ACE_TYPE => continue,
            ACCESS_ALLOWED_ACE_TYPE => {}
            _ => {
                return Err(format!(
                    "{shown}: its access list has an entry lysis can't check; give only yourself write access"
                ));
            }
        }
        // SAFETY: an ACCESS_ALLOWED_ACE, whose SID starts at SidStart.
        let allowed = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
        if allowed.Mask & WRITE_RIGHTS == 0 {
            continue;
        }
        let sid: PSID = (&raw const allowed.SidStart).cast_mut().cast();
        // SAFETY: both are valid SIDs.
        let ok = unsafe {
            EqualSid(sid, user) != 0
                || IsWellKnownSid(sid, WinLocalSystemSid) != 0
                || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
        };
        if !ok {
            return Err(format!(
                "{shown}: others can write to it; in its Properties, Security, give write access only to yourself, SYSTEM and Administrators"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_in_the_users_temp_folder_passes() {
        let d = tempfile::tempdir().expect("dir");
        let f = d.path().join("config.yml");
        std::fs::write(&f, "jobs: 1\n").expect("write");
        check(&f).expect("private");
    }

    #[test]
    fn a_missing_file_is_named() {
        let e = check(Path::new("C:\\nonexistent\\lysis.yml")).expect_err("missing");
        assert!(e.contains("lysis.yml"), "{e}");
    }
}
