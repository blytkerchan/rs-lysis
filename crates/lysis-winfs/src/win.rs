//! The Windows half: every `unsafe` block of the crate.

use std::fs::File;
use std::mem::offset_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_NOT_ALL_ASSIGNED, ERROR_SUCCESS, GetLastError, HANDLE, LUID, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    GetNamedSecurityInfoW, GetSecurityInfo, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
    AdjustTokenPrivileges, DACL_SECURITY_INFORMATION, EqualSid, GROUP_SECURITY_INFORMATION, GetAce,
    GetAclInformation, GetSecurityDescriptorLength, GetTokenInformation, INHERIT_ONLY_ACE,
    IsWellKnownSid, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SE_PRIVILEGE_ENABLED, SE_RESTORE_NAME, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_USER, TokenUser, WinBuiltinAdministratorsSid,
    WinLocalSystemSid,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
const SYSTEM_AUDIT_ACE_TYPE: u8 = 2;
const SYSTEM_ALARM_ACE_TYPE: u8 = 3;
/// Every right that lets someone change the file or who may, or add or
/// remove files in a folder (`FILE_ADD_FILE` and `FILE_ADD_SUBDIRECTORY` share
/// their bits with `FILE_WRITE_DATA` and `FILE_APPEND_DATA`).
const WRITE_RIGHTS: u32 = 0x0002 // FILE_WRITE_DATA
    | 0x0004 // FILE_APPEND_DATA
    | 0x0010 // FILE_WRITE_EA
    | 0x0040 // FILE_DELETE_CHILD, on a folder
    | 0x0100 // FILE_WRITE_ATTRIBUTES
    | 0x0001_0000 // DELETE
    | 0x0004_0000 // WRITE_DAC
    | 0x0008_0000 // WRITE_OWNER
    | 0x1000_0000 // GENERIC_ALL
    | 0x4000_0000; // GENERIC_WRITE

/// Every right that lets someone read a file's contents, on top of the
/// rights to change it, for a file that holds a secret.
const SECRET_RIGHTS: u32 = WRITE_RIGHTS
    | 0x0001 // FILE_READ_DATA
    | 0x0020 // FILE_EXECUTE: a section mapped to execute can be read
    | 0x2000_0000 // GENERIC_EXECUTE
    | 0x8000_0000; // GENERIC_READ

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
        // SAFETY: a handle from OpenProcessToken or ReOpenFile, closed once.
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

/// What to read a security descriptor from.
enum Target<'a> {
    Handle(HANDLE),
    Path(&'a Path),
}

/// A security descriptor's owner and access list, kept alive by the
/// descriptor they point into.
struct Descriptor {
    owner: PSID,
    dacl: *mut ACL,
    _sd: Local,
}

fn descriptor(target: &Target<'_>, shown: &str) -> Result<Descriptor, String> {
    let mut owner: PSID = ptr::null_mut();
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    let what = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let rc = match target {
        // SAFETY: an open handle and valid out pointers.
        Target::Handle(h) => unsafe {
            GetSecurityInfo(
                *h,
                SE_FILE_OBJECT,
                what,
                &raw mut owner,
                ptr::null_mut(),
                &raw mut dacl,
                ptr::null_mut(),
                &raw mut sd,
            )
        },
        Target::Path(p) => {
            let wide: Vec<u16> = p.as_os_str().encode_wide().chain([0]).collect();
            // SAFETY: a NUL-terminated path and valid out pointers.
            unsafe {
                GetNamedSecurityInfoW(
                    wide.as_ptr(),
                    SE_FILE_OBJECT,
                    what,
                    &raw mut owner,
                    ptr::null_mut(),
                    &raw mut dacl,
                    ptr::null_mut(),
                    &raw mut sd,
                )
            }
        }
    };
    if rc != ERROR_SUCCESS {
        return Err(format!(
            "{shown}: can't read who may change it: {}",
            std::io::Error::from_raw_os_error(rc.cast_signed())
        ));
    }
    Ok(Descriptor {
        owner,
        dacl,
        _sd: Local(sd),
    })
}

/// Whether `sid` is the current user, SYSTEM or Administrators.
fn trusted(sid: PSID, user: PSID) -> bool {
    // SAFETY: both are valid SIDs.
    unsafe {
        EqualSid(sid, user) != 0
            || IsWellKnownSid(sid, WinLocalSystemSid) != 0
            || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
    }
}

fn check_descriptor(d: &Descriptor, shown: &str) -> Result<(), String> {
    check_rights(
        d,
        shown,
        WRITE_RIGHTS,
        (
            "write to",
            "in its Properties, Security, give write access only to yourself, SYSTEM and Administrators",
        ),
    )
}

/// Check `d` as [`check_descriptor`] does, refusing anyone else who holds
/// any of `rights`; `what` names what they could do and how to fix it.
fn check_rights(
    d: &Descriptor,
    shown: &str,
    rights: u32,
    (verb, fix): (&str, &str),
) -> Result<(), String> {
    let user_buf = current_user()?;
    // SAFETY: the buffer holds a TOKEN_USER and is aligned for it.
    let user: PSID = unsafe { (*user_buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    if d.owner.is_null() || !trusted(d.owner, user) {
        return Err(format!(
            "{shown}: someone else owns it, so they can change who may write to it; take ownership of it, or move it to a folder you own"
        ));
    }
    if d.dacl.is_null() {
        return Err(format!(
            "{shown}: it has no access list, so everyone can {verb} it; {fix}"
        ));
    }
    let mut info = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    // SAFETY: a valid ACL and a buffer of the right size.
    if unsafe {
        GetAclInformation(
            d.dacl,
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
        if unsafe { GetAce(d.dacl, i, &raw mut ace) } == 0 {
            return Err(format!("{shown}: can't read its access list"));
        }
        // SAFETY: every ACE starts with an ACE_HEADER.
        let header = unsafe { ace.cast::<ACE_HEADER>().read_unaligned() };
        if u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0 {
            continue;
        }
        match header.AceType {
            ACCESS_DENIED_ACE_TYPE | SYSTEM_AUDIT_ACE_TYPE | SYSTEM_ALARM_ACE_TYPE => continue,
            ACCESS_ALLOWED_ACE_TYPE => {}
            _ => {
                return Err(format!(
                    "{shown}: its access list has an entry lysis can't check; {fix}"
                ));
            }
        }
        // SAFETY: an ACCESS_ALLOWED_ACE starts with its header and mask.
        let mask = unsafe {
            ace.wrapping_byte_add(offset_of!(ACCESS_ALLOWED_ACE, Mask))
                .cast::<u32>()
                .read_unaligned()
        };
        if mask & rights == 0 {
            continue;
        }
        // The SID runs on past the struct, so it is addressed from the raw
        // ACE pointer, which covers the whole entry.
        let sid: PSID = ace.wrapping_byte_add(offset_of!(ACCESS_ALLOWED_ACE, SidStart));
        if !trusted(sid, user) {
            return Err(format!("{shown}: others can {verb} it; {fix}"));
        }
    }
    Ok(())
}

/// Check the open config file `file` (at `path`): its owner must be the
/// current user, SYSTEM or Administrators, and its access list may grant
/// write access only to those. The check reads the open file, so it can't
/// be swapped for another between the check and the read.
///
/// # Errors
/// A message naming the file and what to change.
pub fn check_file(file: &File, path: &Path) -> Result<(), String> {
    let shown = path.display().to_string();
    let h: HANDLE = file.as_raw_handle();
    check_descriptor(&descriptor(&Target::Handle(h), &shown)?, &shown)
}

/// Check the open file `file` (at `path`) that holds a secret, such as a
/// password: as [`check_file`] does, and its access list may grant read
/// access only to the current user, SYSTEM and Administrators too.
///
/// # Errors
/// A message naming the file and what to change.
pub fn check_secret_file(file: &File, path: &Path) -> Result<(), String> {
    let shown = path.display().to_string();
    let h: HANDLE = file.as_raw_handle();
    check_rights(
        &descriptor(&Target::Handle(h), &shown)?,
        &shown,
        SECRET_RIGHTS,
        (
            "read",
            "in its Properties, Security, give access only to yourself, SYSTEM and Administrators",
        ),
    )
}

/// Check the folder `dir` that holds the config file `file` the same way,
/// counting the rights to add or delete files in it as write access.
///
/// # Errors
/// A message naming the folder and what to change.
pub fn check_folder(dir: &Path, file: &Path) -> Result<(), String> {
    let shown = format!(
        "{} (the folder the config file {} is in)",
        dir.display(),
        file.display()
    );
    check_descriptor(&descriptor(&Target::Path(dir), &shown)?, &shown)
}

/// Check a folder as [`check_folder`] does, naming it as `what` (such as
/// "the plugin folder") in a message.
///
/// # Errors
/// A message naming the folder and what to change.
pub fn check_named_folder(dir: &Path, what: &str) -> Result<(), String> {
    let shown = format!("{} ({what})", dir.display());
    check_descriptor(&descriptor(&Target::Path(dir), &shown)?, &shown)
}

/// Set the attributes of the open `file` that `mask` names to those in
/// `attributes`, leaving the rest as they are. `file` must be open with
/// write access to its attributes. Only the bits of
/// `FILE_ATTRIBUTE_READONLY`, `HIDDEN`, `SYSTEM` and `ARCHIVE` (0x27) can
/// be set: others in `mask` are ignored.
///
/// # Errors
/// The system's error when the attributes can't be read or set.
pub fn set_attributes(file: &File, mask: u32, attributes: u32) -> std::io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_BASIC_INFO, FileBasicInfo, GetFileInformationByHandleEx, SetFileInformationByHandle,
    };
    /// What a program may set.
    const SETTABLE: u32 = 0x1 | 0x2 | 0x4 | 0x20;
    /// What Windows reads as "no change" for an attribute word of 0.
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
    let mask = mask & SETTABLE;
    let h: HANDLE = file.as_raw_handle();
    let size = u32::try_from(size_of::<FILE_BASIC_INFO>()).expect("a small struct");
    // SAFETY: an all-zero FILE_BASIC_INFO is valid: it is plain integers.
    let mut info: FILE_BASIC_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: `h` is the open handle `file` owns, valid for this call;
    // `info` is a writable FILE_BASIC_INFO of `size` bytes, which is what
    // FileBasicInfo asks for.
    let read = unsafe {
        GetFileInformationByHandleEx(h, FileBasicInfo, ptr::from_mut(&mut info).cast(), size)
    };
    if read == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut word = (info.FileAttributes & !mask) | (attributes & mask);
    if word == 0 {
        word = FILE_ATTRIBUTE_NORMAL;
    }
    info.FileAttributes = word;
    // Zero times mean "leave it as it is", so only the attributes change.
    info.CreationTime = 0;
    info.LastAccessTime = 0;
    info.LastWriteTime = 0;
    info.ChangeTime = 0;
    // SAFETY: as above; `info` is a FILE_BASIC_INFO of `size` bytes, read
    // only for the length of the call.
    let set =
        unsafe { SetFileInformationByHandle(h, FileBasicInfo, ptr::from_ref(&info).cast(), size) };
    if set == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// What of a security descriptor lysis records and sets back.
const RECORDED: u32 =
    OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;

/// The self-relative security descriptor (owner, group and access list)
/// of the file or folder at `path`, never following a link: a link
/// swapped in after the walk looked gives its own descriptor, not its
/// target's.
///
/// # Errors
/// The system's error when it can't be opened or read.
pub fn security_descriptor_at(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, READ_CONTROL,
    };
    let file = std::fs::OpenOptions::new()
        .access_mode(READ_CONTROL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    security_descriptor_of(&file)
}

/// The self-relative security descriptor (owner, group and access list)
/// of the open `file`, which must be open with read access to it.
///
/// # Errors
/// The system's error when it can't be read.
pub fn security_descriptor_of(file: &File) -> std::io::Result<Vec<u8>> {
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: the handle `file` owns and a valid out pointer.
    let rc = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            RECORDED,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut sd,
        )
    };
    copied(rc, sd)
}

/// The octets of the self-relative descriptor `sd` that a `Get...Info`
/// call gave with `rc`, freed after.
fn copied(rc: u32, sd: PSECURITY_DESCRIPTOR) -> std::io::Result<Vec<u8>> {
    if rc != ERROR_SUCCESS {
        return Err(std::io::Error::from_raw_os_error(rc.cast_signed()));
    }
    let owned = Local(sd);
    // SAFETY: a valid self-relative descriptor from the call.
    let len = unsafe { GetSecurityDescriptorLength(owned.0) } as usize;
    // SAFETY: the descriptor is `len` bytes long and lives until `owned`
    // drops, after the copy.
    Ok(unsafe { std::slice::from_raw_parts(owned.0.cast::<u8>(), len) }.to_vec())
}

/// The restore privilege (`SeRestorePrivilege`, an administrator's),
/// enabled while this lives so a restore can give any owner, and put back
/// as it was when it drops, so nothing after the extract in the same
/// process keeps it.
struct RestorePrivilege {
    token: Token,
    previous: TOKEN_PRIVILEGES,
}

/// No privileges, for the previous state to be written into.
const NO_PRIVILEGES: TOKEN_PRIVILEGES = TOKEN_PRIVILEGES {
    PrivilegeCount: 0,
    Privileges: [LUID_AND_ATTRIBUTES {
        Luid: LUID {
            LowPart: 0,
            HighPart: 0,
        },
        Attributes: 0,
    }],
};

impl RestorePrivilege {
    /// Enable it, where the user holds it; none when they don't, and
    /// nothing changed.
    fn enable() -> Option<Self> {
        let mut h: HANDLE = ptr::null_mut();
        // SAFETY: valid out pointer; the pseudo handle needs no closing.
        let opened = unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &raw mut h,
            )
        };
        if opened == 0 {
            return None;
        }
        let token = Token(h);
        let mut luid = NO_PRIVILEGES.Privileges[0].Luid;
        // SAFETY: a NUL-terminated name from windows-sys and a valid out
        // pointer.
        if unsafe { LookupPrivilegeValueW(ptr::null(), SE_RESTORE_NAME, &raw mut luid) } == 0 {
            return None;
        }
        let wanted = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        let mut previous = NO_PRIVILEGES;
        let mut len = 0u32;
        let size = u32::try_from(std::mem::size_of::<TOKEN_PRIVILEGES>()).unwrap_or(0);
        // SAFETY: a token opened to adjust privileges, one whole
        // TOKEN_PRIVILEGES in, and room for one out, which is all a change
        // of one privilege writes.
        let ok = unsafe {
            AdjustTokenPrivileges(
                token.0,
                0,
                &raw const wanted,
                size,
                &raw mut previous,
                &raw mut len,
            )
        };
        // A user who doesn't hold it gets ERROR_NOT_ALL_ASSIGNED, and
        // nothing changed.
        // SAFETY: reads this thread's last error.
        if ok == 0 || unsafe { GetLastError() } == ERROR_NOT_ALL_ASSIGNED {
            return None;
        }
        Some(Self { token, previous })
    }
}

impl Drop for RestorePrivilege {
    fn drop(&mut self) {
        if self.previous.PrivilegeCount > 0 {
            // SAFETY: the token is still open, and the previous state is
            // what AdjustTokenPrivileges wrote.
            unsafe {
                AdjustTokenPrivileges(
                    self.token.0,
                    0,
                    &raw const self.previous,
                    0,
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
        }
    }
}

/// `file` opened again for `rights`, never through a link.
fn reopened(file: &File, rights: u32) -> std::io::Result<Token> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, ReOpenFile,
    };
    // SAFETY: the handle `file` owns; the new handle is closed when the
    // Token drops.
    let h = unsafe {
        ReOpenFile(
            file.as_raw_handle(),
            rights,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    Ok(Token(h))
}

/// Set the owner, group and access list of the open `file` from the
/// self-relative descriptor `sd`, the access list protected from
/// inheritance or not as `sd` says. The file is opened again for the
/// rights this needs, never through a link. `sd` is checked with
/// [`crate::winsd`] first, so Windows only ever reads a descriptor whose
/// every part lies inside it.
///
/// Gives `Some` of the reason when Windows won't let this user give the
/// owner or group, and the access list was set without them.
///
/// # Errors
/// `InvalidData` when `sd` is malformed, and the system's error when the
/// access list can't be set.
pub fn set_security(file: &File, sd: &[u8]) -> std::io::Result<Option<std::io::Error>> {
    apply_security(file, sd, false)
}

/// As [`set_security`], but the descriptor is set exactly as recorded,
/// its inherited entries included, and nothing spreads to what the folder
/// or file holds: for a folder with entries already in it, whose own
/// recorded descriptors must stay theirs.
///
/// # Errors
/// As [`set_security`].
pub fn set_security_exactly(file: &File, sd: &[u8]) -> std::io::Result<Option<std::io::Error>> {
    apply_security(file, sd, true)
}

/// The volume serial number and file index of the open `file`: which file
/// it is, so one swapped in at its path is told from it.
///
/// # Errors
/// The system's error when they can't be read.
pub fn file_id(file: &File) -> std::io::Result<(u32, u64)> {
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    // SAFETY: all-zero is a valid value of this plain struct of integers
    // and times.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the handle `file` owns and a valid out pointer.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut info) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    Ok((info.dwVolumeSerialNumber, index))
}

/// Which file `file` is, as hard links see it: its volume serial number
/// and 128-bit file id (unique on ReFS too, where the 64-bit index of
/// [`file_id`] isn't), and how many names it has.
///
/// # Errors
/// The system's error when it can't be read.
pub fn link_id(file: &File) -> std::io::Result<((u64, u128), u32)> {
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ID_INFO, FileIdInfo, GetFileInformationByHandle,
        GetFileInformationByHandleEx,
    };
    let mut id = FILE_ID_INFO::default();
    let size = u32::try_from(std::mem::size_of::<FILE_ID_INFO>()).expect("a small struct");
    // SAFETY: the handle `file` owns, an out pointer to a FILE_ID_INFO and
    // its size, as the FileIdInfo class asks.
    if unsafe {
        GetFileInformationByHandleEx(file.as_raw_handle(), FileIdInfo, (&raw mut id).cast(), size)
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: all-zero is a valid value of this plain struct of integers
    // and times.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the handle `file` owns and a valid out pointer.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut info) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let key = (
        id.VolumeSerialNumber,
        u128::from_le_bytes(id.FileId.Identifier),
    );
    Ok((key, info.nNumberOfLinks))
}

/// The file at `path`, opened as a reparse point and never through one,
/// for [`link_id`]: which file it is, and how many names it has.
///
/// # Errors
/// The system's error when it can't be opened or read.
pub fn link_id_of(path: &std::path::Path) -> std::io::Result<((u64, u128), u32)> {
    link_id(&open_attributes(path)?)
}

/// The file at `path`, opened as a reparse point and never through one,
/// with the right to read its attributes and no more: enough to list its
/// streams or read its id.
///
/// # Errors
/// The system's error when it can't be opened.
pub fn open_attributes(path: &std::path::Path) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    };
    std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

/// [`set_security`], or with `exactly` [`set_security_exactly`].
fn apply_security(
    file: &File,
    sd: &[u8],
    exactly: bool,
) -> std::io::Result<Option<std::io::Error>> {
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_INVALID_OWNER, ERROR_INVALID_PRIMARY_GROUP,
    };
    use windows_sys::Win32::Security::Authorization::SetSecurityInfo;
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorControl, GetSecurityDescriptorDacl, GetSecurityDescriptorGroup,
        GetSecurityDescriptorOwner, IsValidSecurityDescriptor, PROTECTED_DACL_SECURITY_INFORMATION,
        SE_DACL_PROTECTED, SetKernelObjectSecurity, UNPROTECTED_DACL_SECURITY_INFORMATION,
    };
    use windows_sys::Win32::Storage::FileSystem::{READ_CONTROL, WRITE_DAC, WRITE_OWNER};
    if let Some(why) = crate::winsd::problem(sd) {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, why));
    }
    // A u64 buffer, so the descriptor at its start is aligned.
    let mut buf = vec![0u64; sd.len().div_ceil(8)];
    // SAFETY: the buffer holds at least `sd.len()` bytes and doesn't
    // overlap `sd`.
    unsafe { ptr::copy_nonoverlapping(sd.as_ptr(), buf.as_mut_ptr().cast::<u8>(), sd.len()) };
    let psd: PSECURITY_DESCRIPTOR = buf.as_mut_ptr().cast();
    // SAFETY: `psd` points to `sd.len()` readable bytes that live as long
    // as `buf`, and `winsd` found it self-relative, at least its header
    // long, and every part (owner, group, access list and each entry's
    // SID) inside those bytes, so Windows reads nothing past them.
    if unsafe { IsValidSecurityDescriptor(psd) } == 0
        // SAFETY: as above.
        || unsafe { GetSecurityDescriptorLength(psd) } as usize > sd.len()
    {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut owner: PSID = ptr::null_mut();
    let mut group: PSID = ptr::null_mut();
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut control = 0u16;
    let (mut revision, mut present, mut defaulted) = (0u32, 0, 0);
    // SAFETY: a valid descriptor and valid out pointers; the parts point
    // into `buf`, which outlives their use below.
    let read = unsafe {
        GetSecurityDescriptorOwner(psd, &raw mut owner, &raw mut defaulted) != 0
            && GetSecurityDescriptorGroup(psd, &raw mut group, &raw mut defaulted) != 0
            && GetSecurityDescriptorDacl(psd, &raw mut present, &raw mut dacl, &raw mut defaulted)
                != 0
            && GetSecurityDescriptorControl(psd, &raw mut control, &raw mut revision) != 0
    };
    if !read {
        return Err(std::io::Error::last_os_error());
    }
    // `winsd` refuses a descriptor without any of the three; this keeps a
    // null part from ever reaching SetSecurityInfo, which would read a
    // null access list as one that lets anyone do anything.
    if owner.is_null() || group.is_null() || present == 0 || dacl.is_null() {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let inheritance = if control & SE_DACL_PROTECTED != 0 {
        PROTECTED_DACL_SECURITY_INFORMATION
    } else {
        UNPROTECTED_DACL_SECURITY_INFORMATION
    };
    let _privilege = RestorePrivilege::enable();
    let set = |handle: &Token, what: u32, owner: PSID, group: PSID| {
        if exactly {
            // SAFETY: an open handle with the rights `what` needs, and a
            // descriptor in `buf`, which is still alive and which `winsd`
            // and Windows found whole.
            let ok = unsafe { SetKernelObjectSecurity(handle.0, what, psd) };
            if ok != 0 {
                return ERROR_SUCCESS;
            }
            // SAFETY: reads this thread's last error.
            return unsafe { GetLastError() };
        }
        // SAFETY: an open handle with the rights `what` needs, and parts
        // that point into `buf`, which is still alive, or are null where
        // `what` leaves them out.
        unsafe {
            SetSecurityInfo(
                handle.0,
                SE_FILE_OBJECT,
                what | inheritance,
                owner,
                group,
                dacl,
                ptr::null(),
            )
        }
    };
    // The access list alone, when this user may not give the owner: on a
    // handle with just the rights it needs.
    let dacl_only = |why: std::io::Error| {
        let handle = reopened(file, WRITE_DAC | READ_CONTROL)?;
        match set(
            &handle,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
        ) {
            ERROR_SUCCESS => Ok(Some(why)),
            rc => Err(std::io::Error::from_raw_os_error(rc.cast_signed())),
        }
    };
    let handle = match reopened(file, WRITE_DAC | WRITE_OWNER | READ_CONTROL) {
        Ok(handle) => handle,
        Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED.cast_signed()) => {
            return dacl_only(e);
        }
        Err(e) => return Err(e),
    };
    match set(&handle, RECORDED, owner, group) {
        ERROR_SUCCESS => Ok(None),
        rc @ (ERROR_INVALID_OWNER | ERROR_INVALID_PRIMARY_GROUP) => {
            dacl_only(std::io::Error::from_raw_os_error(rc.cast_signed()))
        }
        rc => Err(std::io::Error::from_raw_os_error(rc.cast_signed())),
    }
}

/// The names of the alternate data streams of `file`: its named `$DATA`
/// streams, without their `:` and `:$DATA`, in the order the file system
/// gives, and how many it left out because their names aren't valid
/// UTF-16.
///
/// # Errors
/// The system's error when the list can't be read.
pub fn streams_of(file: &File) -> std::io::Result<(Vec<String>, usize)> {
    use windows_sys::Win32::Foundation::{
        ERROR_HANDLE_EOF, ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA,
        ERROR_NOT_SUPPORTED,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_STREAM_INFO, FileStreamInfo, GetFileInformationByHandleEx,
    };
    /// Enough for any list NTFS can hold is far past this; a list that
    /// doesn't fit is refused rather than grown without end.
    const MOST: usize = 16 << 20;
    // u64 cells keep the buffer aligned as FILE_STREAM_INFO needs.
    let mut cells: Vec<u64> = vec![0; 8 << 10];
    loop {
        let size = u32::try_from(cells.len() * 8).expect("a buffer below 4 GiB");
        // SAFETY: the handle `file` owns, a writable buffer and its size.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                FileStreamInfo,
                cells.as_mut_ptr().cast(),
                size,
            )
        };
        if ok != 0 {
            break;
        }
        // SAFETY: reads the calling thread's last error.
        match unsafe { GetLastError() } {
            // No streams, or a file system without them (FAT, exFAT, some
            // shares): none to list.
            ERROR_HANDLE_EOF
            | ERROR_INVALID_FUNCTION
            | ERROR_NOT_SUPPORTED
            | ERROR_INVALID_PARAMETER => return Ok((Vec::new(), 0)),
            ERROR_MORE_DATA if cells.len() * 8 < MOST => {
                let grown = cells.len() * 2;
                cells.resize(grown, 0);
            }
            e => {
                return Err(std::io::Error::from_raw_os_error(
                    i32::try_from(e).unwrap_or(i32::MAX),
                ));
            }
        }
    }
    let bytes: &[u8] =
        // SAFETY: the same memory, as the octets it is.
        unsafe { std::slice::from_raw_parts(cells.as_ptr().cast::<u8>(), cells.len() * 8) };
    let name_at = offset_of!(FILE_STREAM_INFO, StreamName);
    let mut names = Vec::new();
    let mut bad = 0;
    let mut at = 0usize;
    loop {
        let field = |off: usize| -> Option<u32> {
            let b = bytes.get(at + off..at + off + 4)?;
            Some(u32::from_le_bytes(b.try_into().ok()?))
        };
        let (Some(next), Some(len)) = (field(0), field(4)) else {
            break;
        };
        let len = len as usize;
        let Some(raw) = bytes.get(at + name_at..at + name_at + len) else {
            break;
        };
        let wide: Vec<u16> = raw
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        match String::from_utf16(&wide) {
            Ok(full) => {
                // ":name:$DATA"; "::$DATA" is the file's own data.
                if let Some(name) = full
                    .strip_prefix(':')
                    .and_then(|n| n.strip_suffix(":$DATA"))
                    .filter(|n| !n.is_empty())
                {
                    names.push(name.to_owned());
                }
            }
            Err(_) => bad += 1,
        }
        // Each entry starts past the last, inside the buffer.
        match at.checked_add(next as usize) {
            Some(n) if next != 0 && n < bytes.len() => at = n,
            _ => break,
        }
    }
    Ok((names, bad))
}

/// The alternate data stream `name` of `file`, opened through the file's
/// own handle and never by path: to read it, or, with `create`, made or
/// emptied to write it.
///
/// # Errors
/// The system's error when it can't be opened.
pub fn open_stream(file: &File, name: &str, create: bool) -> std::io::Result<File> {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_OVERWRITE_IF,
        FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile,
    };
    use windows_sys::Win32::Foundation::{
        OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError, UNICODE_STRING,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, SYNCHRONIZE,
    };
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    if name.is_empty() || name.contains([':', '\\', '/', '\0']) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a stream name",
        ));
    }
    let mut wide: Vec<u16> = std::ffi::OsStr::new(&format!(":{name}:$DATA"))
        .encode_wide()
        .collect();
    let bytes = u16::try_from(wide.len() * 2).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "a stream name too long")
    })?;
    let object = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: wide.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: u32::try_from(std::mem::size_of::<OBJECT_ATTRIBUTES>()).expect("small"),
        RootDirectory: file.as_raw_handle(),
        ObjectName: &raw const object,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: ptr::null(),
        SecurityQualityOfService: ptr::null(),
    };
    let (access, share, disposition) = if create {
        (
            FILE_GENERIC_WRITE | FILE_GENERIC_READ,
            FILE_SHARE_READ,
            FILE_OVERWRITE_IF,
        )
    } else {
        (
            FILE_GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_OPEN,
        )
    };
    let mut handle: HANDLE = ptr::null_mut();
    // SAFETY: all-zero is a valid value of this plain struct.
    let mut status: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    // SAFETY: valid out pointers, an OBJECT_ATTRIBUTES whose name and root
    // handle outlive the call, and no extended attributes.
    let rc = unsafe {
        NtCreateFile(
            &raw mut handle,
            access | SYNCHRONIZE,
            &raw const attributes,
            &raw mut status,
            ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            share,
            disposition,
            FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
            ptr::null(),
            0,
        )
    };
    if rc < 0 {
        // SAFETY: turns a status into the error it stands for.
        let e = unsafe { RtlNtStatusToDosError(rc) };
        return Err(std::io::Error::from_raw_os_error(
            i32::try_from(e).unwrap_or(i32::MAX),
        ));
    }
    // SAFETY: a handle NtCreateFile just opened, which nothing else owns.
    Ok(unsafe { File::from_raw_handle(handle) })
}

/// The folder at `path`, opened to read its alternate data streams,
/// never through a junction or another reparse point.
///
/// # Errors
/// The system's error, or `InvalidInput` for a reparse point.
pub fn open_folder_for_streams(path: &Path) -> std::io::Result<File> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES,
    };
    // Listing streams and opening one through the handle need no more.
    let dir = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let meta = dir.metadata()?;
    if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a plain folder",
        ));
    }
    Ok(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_descriptor_read_is_set_back_on_another_file() {
        let d = tempfile::tempdir().expect("dir");
        let a = d.path().join("a.txt");
        let b = d.path().join("b.txt");
        std::fs::write(&a, "a").expect("a");
        std::fs::write(&b, "b").expect("b");
        let sd = security_descriptor_at(&a).expect("read by path");
        let file = File::open(&a).expect("open");
        assert_eq!(security_descriptor_of(&file).expect("read by handle"), sd);
        let target = std::fs::OpenOptions::new()
            .write(true)
            .open(&b)
            .expect("open b");
        assert!(set_security(&target, &sd).expect("set").is_none());
        assert!(
            set_security_exactly(&target, &sd)
                .expect("set exactly")
                .is_none()
        );
        security_descriptor_of(&target).expect("read back");
        let id = file_id(&target).expect("id");
        assert_eq!(file_id(&File::open(&b).expect("b again")).expect("id"), id);
        assert_ne!(file_id(&file).expect("a's id"), id);
        let refused = set_security(&target, &[1, 2, 3]).expect_err("malformed");
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn attributes_are_set_and_cleared() {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
        const FILE_READ_ATTRIBUTES: u32 = 0x0080;
        let d = tempfile::tempdir().expect("dir");
        let f = d.path().join("a.txt");
        std::fs::write(&f, "a").expect("write");
        let open = || {
            std::fs::OpenOptions::new()
                .access_mode(FILE_WRITE_ATTRIBUTES | FILE_READ_ATTRIBUTES)
                .open(&f)
                .expect("open")
        };
        set_attributes(&open(), 0x27, 0x2 | 0x20).expect("set");
        let got = std::fs::metadata(&f).expect("meta").file_attributes() & 0x27;
        assert_eq!(got, 0x2 | 0x20);
        set_attributes(&open(), 0x27, 0).expect("clear");
        let got = std::fs::metadata(&f).expect("meta").file_attributes() & 0x27;
        assert_eq!(got, 0);
    }

    #[test]
    fn a_file_in_the_users_temp_folder_passes() {
        let d = tempfile::tempdir().expect("dir");
        let f = d.path().join("config.yml");
        std::fs::write(&f, "jobs: 1\n").expect("write");
        let file = File::open(&f).expect("open");
        check_file(&file, &f).expect("private");
        check_secret_file(&file, &f).expect("secret");
        check_folder(d.path(), &f).expect("private folder");
        check_named_folder(d.path(), "the plugin folder").expect("private folder");
    }

    #[test]
    fn a_missing_file_is_named() {
        let e = check_folder(Path::new("C:\\nonexistent\\lysis"), Path::new("lysis.yml"))
            .expect_err("missing");
        assert!(e.contains("lysis.yml"), "{e}");
        let e = check_named_folder(Path::new("C:\\nonexistent\\lysis"), "the plugin folder")
            .expect_err("missing");
        assert!(e.contains("the plugin folder"), "{e}");
    }

    #[test]
    fn streams_are_listed_read_and_written_through_the_files_handle() {
        let d = tempfile::tempdir().expect("dir");
        let f = d.path().join("a.txt");
        std::fs::write(&f, "main").expect("write");
        let file = File::open(&f).expect("open");
        assert_eq!(streams_of(&file).expect("none").0, Vec::<String>::new());
        let mut path = f.clone().into_os_string();
        path.push(":notes");
        std::fs::write(&path, "beside").expect("a stream");
        let file = File::open(&f).expect("open");
        assert_eq!(
            streams_of(&file).expect("list"),
            (vec!["notes".to_owned()], 0)
        );
        let mut got = String::new();
        std::io::Read::read_to_string(
            &mut open_stream(&file, "notes", false).expect("open"),
            &mut got,
        )
        .expect("read");
        assert_eq!(got, "beside");
        let out = std::fs::OpenOptions::new()
            .write(true)
            .open(&f)
            .expect("for writing");
        std::io::Write::write_all(
            &mut open_stream(&out, "tag", true).expect("create"),
            b"written",
        )
        .expect("write");
        let mut tag = f.into_os_string();
        tag.push(":tag");
        assert_eq!(std::fs::read(&tag).expect("tag"), b"written");
        for bad in ["", "a:b", "a\\b"] {
            assert!(open_stream(&file, bad, false).is_err(), "{bad:?}");
        }
        assert!(open_stream(&file, "absent", false).is_err());
        let dir = open_folder_for_streams(d.path()).expect("folder");
        assert_eq!(streams_of(&dir).expect("none").0, Vec::<String>::new());
        assert!(open_folder_for_streams(&d.path().join("a.txt")).is_err());
    }
}
