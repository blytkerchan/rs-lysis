//! Starting a plugin on Windows: `CreateProcessW` with an attribute list,
//! which Rust's standard library doesn't offer yet (its `raw_attribute` is
//! unstable). The child gets:
//!
//! - only its three pipes: `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` names them,
//!   so no other inheritable handle Lysis holds reaches it;
//! - a job object, assigned as it is created (`PROC_THREAD_ATTRIBUTE_JOB_LIST`),
//!   that caps its memory, kills it and everything it started when Lysis's
//!   handle to the job closes, and, sandboxed, allows no second process;
//! - sandboxed, an AppContainer with no capabilities
//!   (`PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`): no access to the
//!   user's files, the registry beyond what every AppContainer may read, or
//!   the network. Each start gets an AppContainer profile of its own, named
//!   `Vlinder.Lysis.Plugin.` and a random suffix, removed with its folder
//!   once the plugin is gone, so no two plugins, nor two runs of one, share
//!   a SID, a folder they can write or named objects. The copy it runs, and
//!   its folder, are opened to that AppContainer alone.
//! - no console (`DETACHED_PROCESS`), and a job that keeps it from the
//!   desktop, the clipboard, global atoms and system settings.
//!
//! The pipe handles are made inheritable only for the `CreateProcessW` call
//! itself, but another thread's process start that inherits handles
//! without a handle list (as the standard library's does) could still pick
//! them up in that moment: on Windows, every process Lysis starts goes
//! through this crate.

#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::os::windows::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::ptr;

use windows_sys::Win32::Foundation::{
    DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA,
    ERROR_NO_MORE_ITEMS, FILETIME, GENERIC_EXECUTE, GENERIC_READ, GetLastError, HANDLE, LocalFree,
    WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    EXPLICIT_ACCESS_W, GRANT_ACCESS, GetNamedSecurityInfoW, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT,
    SetEntriesInAclW, SetNamedSecurityInfoW, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, FreeSid, NO_INHERITANCE, PSID, SECURITY_CAPABILITIES,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_TRAVERSE, SYNCHRONIZE};
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOB_OBJECT_UILIMIT_DESKTOP,
    JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
    JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectBasicUIRestrictions, JobObjectExtendedLimitInformation, SetInformationJobObject,
    TerminateJobObject,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER_LOCAL_SETTINGS, KEY_READ, RRF_RT_REG_SZ, RegCloseKey, RegEnumKeyExW,
    RegGetValueW, RegOpenKeyExW,
};
use windows_sys::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DETACHED_PROCESS, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess, GetExitCodeProcess, GetProcessTimes, INFINITE,
    InitializeProcThreadAttributeList, OpenProcess, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_JOB_LIST, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
    PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    UpdateProcThreadAttribute, WaitForSingleObject,
};

use crate::profile_name::{Look, Owner, ProfileName};
use crate::{Program, Sandbox};

/// The name every plugin's AppContainer starts with, and the shared
/// profile earlier builds made, which [`remove_profile`] removes.
pub const PROFILE: &str = "Vlinder.Lysis.Plugin";

/// `HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)` and `ERROR_PATH_NOT_FOUND`.
const NOT_FOUND: [i32; 2] = [0x8007_0002_u32.cast_signed(), 0x8007_0003_u32.cast_signed()];

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn last_error() -> io::Error {
    io::Error::last_os_error()
}

/// An `HRESULT` as an error: a Win32 one as its Win32 code.
fn hresult(hr: i32) -> io::Error {
    let u = hr.cast_unsigned();
    if u & 0xFFFF_0000 == 0x8007_0000 {
        io::Error::from_raw_os_error((u & 0xFFFF).cast_signed())
    } else {
        io::Error::from_raw_os_error(hr)
    }
}

/// A SID the system allocated, freed with `FreeSid`.
#[derive(Debug)]
struct Sid(PSID);

impl Drop for Sid {
    fn drop(&mut self) {
        // SAFETY: the SID came from CreateAppContainerProfile, which says to
        // free it with FreeSid, once.
        unsafe { FreeSid(self.0) };
    }
}

/// An AppContainer profile of its own for one start, deleted (with the
/// folder Windows makes for it) when this is dropped: `CreateProcessW`
/// starts an AppContainer only from a profile.
#[derive(Debug)]
struct Profile {
    name: Vec<u16>,
    sid: Sid,
}

impl Drop for Profile {
    fn drop(&mut self) {
        // SAFETY: a NUL-terminated string of ours. Best effort: a profile
        // left behind (Lysis killed) holds nothing another start can use.
        unsafe { DeleteAppContainerProfile(self.name.as_ptr()) };
    }
}

/// When the process behind `process` was created, as a `FILETIME`.
fn created_of(process: HANDLE) -> io::Result<u64> {
    let mut t = [FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    }; 4];
    let [c, e, k, u] = &mut t;
    // SAFETY: a process handle the caller holds, and four out pointers of
    // ours.
    if unsafe { GetProcessTimes(process, c, e, k, u) } == 0 {
        return Err(last_error());
    }
    Ok(u64::from(t[0].dwHighDateTime) << 32 | u64::from(t[0].dwLowDateTime))
}

/// Whether the run of Lysis with process id `pid`, created at `created`,
/// still runs.
fn owner(pid: u32, created: u64) -> Owner {
    // SAFETY: no pointers.
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid) };
    let look = if h.is_null() {
        // SAFETY: no arguments.
        Look::OpenFailed(unsafe { GetLastError() })
    } else {
        // SAFETY: a handle OpenProcess just gave us, closed once, by this.
        let h = unsafe { OwnedHandle::from_raw_handle(h) };
        // SAFETY: our open handle; a zero wait only looks.
        let ended = match unsafe { WaitForSingleObject(h.as_raw_handle(), 0) } {
            WAIT_OBJECT_0 => Some(true),
            WAIT_TIMEOUT => Some(false),
            _ => None,
        };
        Look::Opened {
            created: created_of(h.as_raw_handle()).ok(),
            ended,
        }
    };
    Owner::of(look, created)
}

/// Where Windows maps each AppContainer profile of the current user to its
/// name (its moniker), under the user's local settings
/// (`HKEY_CURRENT_USER\Software\Classes\Local Settings` is the same key).
const MAPPINGS: &str = r"Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings";

/// A registry key of ours, closed when dropped.
struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: a key we opened, closed once.
        unsafe { RegCloseKey(self.0) };
    }
}

/// The names of the current user's AppContainer profiles.
fn monikers() -> io::Result<Vec<String>> {
    let path = wide(OsStr::new(MAPPINGS));
    let mut raw: HKEY = ptr::null_mut();
    // SAFETY: a NUL-terminated path and an out pointer of ours.
    let e = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER_LOCAL_SETTINGS,
            path.as_ptr(),
            0,
            KEY_READ,
            &raw mut raw,
        )
    };
    if e == ERROR_FILE_NOT_FOUND {
        return Ok(Vec::new());
    } else if e != 0 {
        return Err(io::Error::from_raw_os_error(e.cast_signed()));
    }
    let key = Key(raw);
    let value = wide(OsStr::new("Moniker"));
    let mut out = Vec::new();
    for index in 0.. {
        // A SID's text fits in 256; a longer key isn't a mapping.
        let mut sub = [0u16; 256];
        let mut len = sub.len() as u32;
        // SAFETY: our key, a buffer of `len` units and its length; the
        // rest null, as optional.
        let e = unsafe {
            RegEnumKeyExW(
                key.0,
                index,
                sub.as_mut_ptr(),
                &raw mut len,
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        match e {
            0 => {}
            ERROR_NO_MORE_ITEMS => break,
            ERROR_MORE_DATA => continue,
            _ => return Err(io::Error::from_raw_os_error(e.cast_signed())),
        }
        // `len` excludes the NUL that RegEnumKeyExW wrote after the name.
        let mut name = [0u16; 128];
        let mut bytes = (name.len() * 2) as u32;
        // SAFETY: our key, the NUL-terminated subkey name and value name,
        // and a buffer of `bytes` octets; RRF_RT_REG_SZ makes the call
        // NUL-terminate what it returns, or fail.
        let e = unsafe {
            RegGetValueW(
                key.0,
                sub.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_SZ,
                ptr::null_mut(),
                name.as_mut_ptr().cast(),
                &raw mut bytes,
            )
        };
        if e != 0 {
            // Too long to be ours, or no moniker: not a profile Lysis made.
            continue;
        }
        let units = (bytes as usize / 2).saturating_sub(1).min(name.len());
        if let Ok(n) = String::from_utf16(&name[..units]) {
            out.push(n);
        }
    }
    Ok(out)
}

/// Remove every plugin profile whose run of Lysis is gone; how many were
/// removed. A profile whose owner runs, or can't be told, is kept, and so
/// is any name this build doesn't make.
///
/// # Errors
/// When the profiles can't be listed.
pub fn sweep_profiles() -> io::Result<usize> {
    let mut removed = 0;
    for m in monikers()? {
        let Some(n) = ProfileName::parse(&m) else {
            continue;
        };
        if !owner(n.pid, n.created).orphans() {
            continue;
        }
        let name = wide(OsStr::new(&m));
        // SAFETY: a NUL-terminated string of ours.
        let hr = unsafe { DeleteAppContainerProfile(name.as_ptr()) };
        if hr >= 0 {
            removed += 1;
        }
    }
    Ok(removed)
}

/// Make a new profile, named for this run of Lysis and unique among its
/// starts. The first start sweeps the profiles that runs which are gone
/// left (killed before they could remove their own).
fn container() -> io::Result<Profile> {
    static SWEEP: std::sync::Once = std::sync::Once::new();
    // Best effort: a failed sweep leaves profiles for the next run.
    SWEEP.call_once(|| {
        let _ = sweep_profiles();
    });
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    // Unique, not secret: the process id, a counter, the time and the
    // standard library's random hash keys.
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u32(std::process::id());
    h.write_u64(NEXT.fetch_add(1, Ordering::Relaxed));
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos()),
    );
    // SAFETY: the pseudo-handle for this process; nothing to close.
    let created = created_of(unsafe { GetCurrentProcess() })?;
    let name = ProfileName {
        pid: std::process::id(),
        created,
        unique: h.finish(),
    };
    let name = wide(OsStr::new(&name.to_string()));
    let display = wide(OsStr::new("Lysis plugin"));
    let about = wide(OsStr::new(
        "One run of a Lysis codec plugin, with no capabilities.",
    ));
    let mut sid: PSID = ptr::null_mut();
    // SAFETY: NUL-terminated strings and an out pointer, all ours; no
    // capabilities.
    let hr = unsafe {
        CreateAppContainerProfile(
            name.as_ptr(),
            display.as_ptr(),
            about.as_ptr(),
            ptr::null(),
            0,
            &raw mut sid,
        )
    };
    if hr < 0 {
        return Err(hresult(hr));
    }
    Ok(Profile {
        name,
        sid: Sid(sid),
    })
}

/// Remove the shared AppContainer profile an earlier build made, if there
/// is one, and every per-start profile whose run of Lysis is gone (for an
/// uninstall or clean-up command). Each start makes its own and removes it
/// when the plugin is gone.
///
/// # Errors
/// When the shared profile exists and can't be removed, or the profiles
/// can't be listed.
pub fn remove_profile() -> io::Result<()> {
    let name = wide(OsStr::new(PROFILE));
    // SAFETY: a NUL-terminated string of ours.
    let hr = unsafe { DeleteAppContainerProfile(name.as_ptr()) };
    if hr < 0 && !NOT_FOUND.contains(&hr) {
        return Err(hresult(hr));
    }
    sweep_profiles().map(|_| ())
}

/// Give `sid` `rights` to `path`, on top of its access list.
fn grant(path: &Path, sid: &Sid, rights: u32) -> io::Result<()> {
    let name = wide(path.as_os_str());
    let mut old: *mut ACL = ptr::null_mut();
    let mut sd = ptr::null_mut();
    // SAFETY: a NUL-terminated path and out pointers of ours; `sd` holds
    // the descriptor `old` points into, freed below.
    let e = unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut old,
            ptr::null_mut(),
            &raw mut sd,
        )
    };
    if e != 0 {
        return Err(io::Error::from_raw_os_error(e.cast_signed()));
    }
    let access = EXPLICIT_ACCESS_W {
        grfAccessPermissions: rights,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: NO_INHERITANCE,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: sid.0.cast(),
        },
    };
    let mut new: *mut ACL = ptr::null_mut();
    // SAFETY: one entry of ours, the old list from above and an out
    // pointer; `new` is freed below.
    let e = unsafe { SetEntriesInAclW(1, &raw const access, old, &raw mut new) };
    let r = if e == 0 {
        // SAFETY: the path and the new list, both valid here.
        let e = unsafe {
            SetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                new,
                ptr::null(),
            )
        };
        if e == 0 {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(e.cast_signed()))
        }
    } else {
        Err(io::Error::from_raw_os_error(e.cast_signed()))
    };
    // SAFETY: both were allocated by the calls above, to be freed with
    // LocalFree; LocalFree takes null.
    unsafe {
        LocalFree(new.cast());
        LocalFree(sd);
    }
    r
}

/// What [`spawn`](crate::spawn) starts: the Windows half of
/// `std::process::Command` that the plugin host uses, with the sandbox.
#[derive(Debug)]
pub struct Command {
    program: PathBuf,
    args: Vec<OsString>,
    raw: Vec<OsString>,
    /// `None`: Lysis's own environment, as the standard library's default.
    env: Option<Vec<(OsString, OsString)>>,
    cwd: Option<PathBuf>,
    max_memory: Option<usize>,
    sandboxed: bool,
    /// The AppContainer it runs in, sandboxed.
    sandboxed_as: Option<Profile>,
}

impl Command {
    /// A command that starts `program`, found as `CreateProcessW` finds the
    /// first word of a command line, with Lysis's own environment (the
    /// plugin host always gives its own, empty).
    pub fn new(program: impl AsRef<OsStr>) -> Self {
        Self {
            program: PathBuf::from(program.as_ref()),
            args: Vec::new(),
            raw: Vec::new(),
            env: None,
            cwd: None,
            max_memory: None,
            sandboxed: false,
            sandboxed_as: None,
        }
    }

    /// Add arguments, quoted as the C runtime reads them.
    pub fn args<I, S>(&mut self, args: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.args
            .extend(args.into_iter().map(|a| a.as_ref().to_owned()));
        self
    }

    /// Add text to the command line as it is, after the arguments.
    pub fn raw_arg(&mut self, text: impl AsRef<OsStr>) -> &mut Self {
        self.raw.push(text.as_ref().to_owned());
        self
    }

    /// Start it in `dir`.
    pub fn current_dir(&mut self, dir: impl AsRef<Path>) -> &mut Self {
        self.cwd = Some(dir.as_ref().to_owned());
        self
    }

    /// The program to start, when its path is absolute: then
    /// `CreateProcessW` runs exactly that file and searches nowhere.
    fn application(&self) -> Option<Vec<u16>> {
        self.program
            .is_absolute()
            .then(|| wide(self.program.as_os_str()))
    }

    /// The command line: the program and the arguments, quoted.
    fn command_line(&self) -> io::Result<Vec<u16>> {
        let mut line = Vec::new();
        quote(self.program.as_os_str(), &mut line, true)?;
        for a in &self.args {
            line.push(u16::from(b' '));
            quote(a, &mut line, false)?;
        }
        for r in &self.raw {
            line.push(u16::from(b' '));
            line.extend(r.encode_wide());
        }
        if line.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "an argument holds a NUL",
            ));
        }
        line.push(0);
        Ok(line)
    }

    /// The environment block: `name=value` strings sorted by name, case
    /// ignored, each ending in NUL, then one more NUL; `None` for Lysis's
    /// own.
    ///
    /// # Errors
    /// When a name is empty or holds `=` or NUL, or a value holds NUL.
    fn environment(&self) -> io::Result<Option<Vec<u16>>> {
        let Some(env) = self.env.as_ref() else {
            return Ok(None);
        };
        let bad = || io::Error::new(io::ErrorKind::InvalidInput, "a bad environment variable");
        let mut vars = Vec::with_capacity(env.len());
        for (k, v) in env {
            let k: Vec<u16> = k.encode_wide().collect();
            let v: Vec<u16> = v.encode_wide().collect();
            if k.is_empty() || k.contains(&0) || k.contains(&u16::from(b'=')) || v.contains(&0) {
                return Err(bad());
            }
            let upper: Vec<u16> = k
                .iter()
                .map(|&c| {
                    if (0x61..=0x7a).contains(&c) {
                        c - 0x20
                    } else {
                        c
                    }
                })
                .collect();
            vars.push((upper, k, v));
        }
        vars.sort_by(|a, b| a.0.cmp(&b.0));
        let mut block = Vec::new();
        for (_, k, v) in vars {
            block.extend(k);
            block.push(u16::from(b'='));
            block.extend(v);
            block.push(0);
        }
        if block.is_empty() {
            block.push(0);
        }
        block.push(0);
        Ok(Some(block))
    }
}

/// Add `arg` to a command line as the C runtime splits it: in quotes when
/// it is empty or holds a space, tab or quote, with each quote and the
/// backslashes before it escaped.
fn quote(arg: &OsStr, out: &mut Vec<u16>, always: bool) -> io::Result<()> {
    let s: Vec<u16> = arg.encode_wide().collect();
    let special =
        |c: &u16| *c == u16::from(b' ') || *c == u16::from(b'\t') || *c == u16::from(b'"');
    if !always && !s.is_empty() && !s.iter().any(special) {
        out.extend(s);
        return Ok(());
    }
    if always && s.contains(&u16::from(b'"')) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a program's path holds a quote",
        ));
    }
    out.push(u16::from(b'"'));
    let mut backslashes = 0;
    for c in s {
        if c == u16::from(b'\\') {
            backslashes += 1;
        } else {
            if c == u16::from(b'"') {
                out.extend(std::iter::repeat_n(u16::from(b'\\'), backslashes + 1));
            }
            backslashes = 0;
        }
        out.push(c);
    }
    out.extend(std::iter::repeat_n(u16::from(b'\\'), backslashes));
    out.push(u16::from(b'"'));
    Ok(())
}

/// A started child: its process and the job it runs in.
#[derive(Debug)]
pub struct Child {
    process: OwnedHandle,
    pid: u32,
    job: OwnedHandle,
    /// Its AppContainer's profile, removed once it is gone.
    profile: Option<Profile>,
}

impl Child {
    /// Its process id.
    #[must_use]
    pub const fn id(&self) -> u32 {
        self.pid
    }

    /// Kill it and every process in its job.
    ///
    /// # Errors
    /// When the job can't be ended.
    pub fn kill(&mut self) -> io::Result<()> {
        // SAFETY: the job handle is ours and open.
        if unsafe { TerminateJobObject(self.job.as_raw_handle(), 1) } == 0 {
            return Err(last_error());
        }
        Ok(())
    }

    fn status(&self) -> io::Result<ExitStatus> {
        let mut code = 0u32;
        // SAFETY: the process handle is ours and open; `code` is ours.
        if unsafe { GetExitCodeProcess(self.process.as_raw_handle(), &raw mut code) } == 0 {
            return Err(last_error());
        }
        Ok(ExitStatus::from_raw(code))
    }

    /// Wait for it to exit; its exit status.
    ///
    /// # Errors
    /// When the wait fails.
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        // SAFETY: the process handle is ours and open.
        if unsafe { WaitForSingleObject(self.process.as_raw_handle(), INFINITE) } != WAIT_OBJECT_0 {
            return Err(last_error());
        }
        self.status()
    }

    /// Its exit status if it has exited, without waiting.
    ///
    /// # Errors
    /// When the system can't say.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        // SAFETY: the process handle is ours and open.
        match unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) } {
            WAIT_OBJECT_0 => self.status().map(Some),
            WAIT_FAILED => Err(last_error()),
            _ => Ok(None),
        }
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        if self.profile.is_some() {
            // The profile goes only once nothing runs in it: end the job and
            // wait a little for the process (the host has usually reaped it).
            // SAFETY: both handles are ours and open.
            let gone = unsafe {
                TerminateJobObject(self.job.as_raw_handle(), 1);
                WaitForSingleObject(self.process.as_raw_handle(), 5000) == WAIT_OBJECT_0
            };
            if !gone {
                // Never delete a profile something may still run in: leave it.
                std::mem::forget(self.profile.take());
            }
        }
    }
}

impl AsRawHandle for Child {
    fn as_raw_handle(&self) -> RawHandle {
        self.process.as_raw_handle()
    }
}

impl std::os::windows::io::AsHandle for Child {
    fn as_handle(&self) -> std::os::windows::io::BorrowedHandle<'_> {
        self.process.as_handle()
    }
}

/// A handle that `CreateProcessW` lets the child inherit: a duplicate of
/// `h`, closed when the start is done.
fn inheritable(h: &OwnedHandle) -> io::Result<OwnedHandle> {
    let mut dup: HANDLE = ptr::null_mut();
    // SAFETY: duplicating a handle of ours into our own process; the
    // duplicate is owned below.
    let ok = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            h.as_raw_handle(),
            GetCurrentProcess(),
            &raw mut dup,
            0,
            1,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    // SAFETY: DuplicateHandle just made it, and nothing else owns it.
    Ok(unsafe { OwnedHandle::from_raw_handle(dup) })
}

/// The job a plugin runs in: its memory (per process and for the whole
/// job), killed with everything in it when the job's last handle closes,
/// never the desktop, the clipboard, global atoms or system settings, and,
/// sandboxed, one process only.
fn job(max_memory: Option<usize>, sandboxed: bool) -> io::Result<OwnedHandle> {
    // SAFETY: an unnamed job with default security.
    let h = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    if h.is_null() {
        return Err(last_error());
    }
    // SAFETY: CreateJobObjectW just made it, and nothing else owns it.
    let job = unsafe { OwnedHandle::from_raw_handle(h) };
    // SAFETY: a plain C struct, all zeros a valid "no limits".
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    let mut flags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    if let Some(m) = max_memory {
        flags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_JOB_MEMORY;
        info.ProcessMemoryLimit = m;
        info.JobMemoryLimit = m;
    }
    if sandboxed {
        flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        info.BasicLimitInformation.ActiveProcessLimit = 1;
    }
    info.BasicLimitInformation.LimitFlags = flags;
    // SAFETY: the job is ours; `info` is the struct the class names.
    let ok = unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&raw const info).cast(),
            u32::try_from(size_of_val(&info)).unwrap_or(u32::MAX),
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: JOB_OBJECT_UILIMIT_HANDLES
            | JOB_OBJECT_UILIMIT_READCLIPBOARD
            | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
            | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
            | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
            | JOB_OBJECT_UILIMIT_GLOBALATOMS
            | JOB_OBJECT_UILIMIT_DESKTOP
            | JOB_OBJECT_UILIMIT_EXITWINDOWS,
    };
    // SAFETY: the job is ours; `ui` is the struct the class names.
    let ok = unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectBasicUIRestrictions,
            (&raw const ui).cast(),
            u32::try_from(size_of_val(&ui)).unwrap_or(u32::MAX),
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    Ok(job)
}

/// A process-thread attribute list of `count` attributes, deleted on drop.
struct Attributes {
    buf: Vec<usize>,
}

impl Attributes {
    fn new(count: u32) -> io::Result<Self> {
        let mut size = 0usize;
        // SAFETY: asking for the size only, as documented: it fails with
        // ERROR_INSUFFICIENT_BUFFER and sets `size`.
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), count, 0, &raw mut size) };
        let mut buf = vec![0usize; size.div_ceil(size_of::<usize>())];
        // SAFETY: a buffer of at least `size` octets, aligned for pointers.
        if unsafe {
            InitializeProcThreadAttributeList(buf.as_mut_ptr().cast(), count, 0, &raw mut size)
        } == 0
        {
            return Err(last_error());
        }
        Ok(Self { buf })
    }

    fn list(&mut self) -> *mut core::ffi::c_void {
        self.buf.as_mut_ptr().cast()
    }

    /// Set `attribute` to the `size` octets at `value`, which must outlive
    /// the start.
    ///
    /// # Safety
    /// `value` points to `size` octets of the type the attribute takes,
    /// alive until `CreateProcessW` returns.
    unsafe fn set(
        &mut self,
        attribute: u32,
        value: *const core::ffi::c_void,
        size: usize,
    ) -> io::Result<()> {
        // SAFETY: the list was initialized; the caller vouches for `value`.
        let ok = unsafe {
            UpdateProcThreadAttribute(
                self.list(),
                0,
                attribute as usize,
                value,
                size,
                ptr::null_mut(),
                ptr::null(),
            )
        };
        if ok == 0 {
            return Err(last_error());
        }
        Ok(())
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: the list was initialized and is deleted once.
        unsafe { DeleteProcThreadAttributeList(self.list()) };
    }
}

/// Start `cmd` with `stdio` (the child's ends of its pipes) as its standard
/// input, output and error.
pub(crate) fn start(mut cmd: Command, stdio: [&OwnedHandle; 3]) -> io::Result<Child> {
    let ctx =
        |what: &'static str| move |e: io::Error| io::Error::new(e.kind(), format!("{what}: {e}"));
    let app = cmd.application();
    let mut line = cmd.command_line()?;
    let env = cmd.environment()?;
    let cwd = cmd.cwd.as_ref().map(|d| wide(d.as_os_str()));
    let job = job(cmd.max_memory, cmd.sandboxed).map_err(ctx("making its job object"))?;
    let jobs: [HANDLE; 1] = [job.as_raw_handle()];
    let sid = cmd.sandboxed_as.as_ref().map(|p| p.sid.0);
    let caps = SECURITY_CAPABILITIES {
        AppContainerSid: sid.unwrap_or(ptr::null_mut()),
        Capabilities: ptr::null_mut(),
        CapabilityCount: 0,
        Reserved: 0,
    };
    // Last before the start, so the inheritable duplicates live as briefly
    // as they can.
    let pipes = [
        inheritable(stdio[0]).map_err(ctx("handing on its pipes"))?,
        inheritable(stdio[1]).map_err(ctx("handing on its pipes"))?,
        inheritable(stdio[2]).map_err(ctx("handing on its pipes"))?,
    ];
    let handles: [HANDLE; 3] = [
        pipes[0].as_raw_handle(),
        pipes[1].as_raw_handle(),
        pipes[2].as_raw_handle(),
    ];
    let mut attrs = Attributes::new(if sid.is_some() { 3 } else { 2 })
        .map_err(ctx("listing its attributes"))?;
    let set = (|| {
        // SAFETY: each value is the type its attribute takes and lives
        // until the end of this function, after CreateProcessW.
        unsafe {
            attrs.set(
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                handles.as_ptr().cast(),
                size_of_val(&handles),
            )?;
            attrs.set(
                PROC_THREAD_ATTRIBUTE_JOB_LIST,
                jobs.as_ptr().cast(),
                size_of_val(&jobs),
            )?;
            if sid.is_some() {
                attrs.set(
                    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                    (&raw const caps).cast(),
                    size_of_val(&caps),
                )?;
            }
        }
        Ok::<(), io::Error>(())
    })();
    set.map_err(ctx("setting its attributes"))?;
    let mut si = STARTUPINFOEXW::default();
    si.StartupInfo.cb = u32::try_from(size_of::<STARTUPINFOEXW>()).unwrap_or(u32::MAX);
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = handles[0];
    si.StartupInfo.hStdOutput = handles[1];
    si.StartupInfo.hStdError = handles[2];
    si.lpAttributeList = attrs.list();
    let mut pi = PROCESS_INFORMATION::default();
    // SAFETY: every pointer is to a value of ours alive for the call: the
    // program's path, the writable command line, the environment block,
    // the working folder, the startup information with its attribute list,
    // and `pi`. Handles are inherited, but only the three the list names.
    let ok = unsafe {
        CreateProcessW(
            app.as_ref().map_or(ptr::null(), |a| a.as_ptr()),
            line.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | DETACHED_PROCESS,
            env.as_ref().map_or(ptr::null(), |e| e.as_ptr().cast()),
            cwd.as_ref().map_or(ptr::null(), |c| c.as_ptr()),
            &raw const si.StartupInfo,
            &raw mut pi,
        )
    };
    if ok == 0 {
        // SAFETY: reading the calling thread's last error.
        let code = unsafe { GetLastError() };
        return Err(ctx("CreateProcessW")(io::Error::from_raw_os_error(
            code.cast_signed(),
        )));
    }
    drop(attrs);
    drop(pipes);
    // SAFETY: CreateProcessW gave us both handles, owned by nothing else.
    let (process, thread) = unsafe {
        (
            OwnedHandle::from_raw_handle(pi.hProcess),
            OwnedHandle::from_raw_handle(pi.hThread),
        )
    };
    drop(thread);
    Ok(Child {
        process,
        pid: pi.dwProcessId,
        job,
        profile: cmd.sandboxed_as.take(),
    })
}

/// The command that starts the checked copy `program` with `args` and only
/// `env`, in `cwd` (sandboxed: in the copy's own folder, the only one its
/// AppContainer may open), held as `sandbox` says.
///
/// # Errors
/// When the AppContainer or its access to the copy can't be set up.
pub fn command(
    program: &Program,
    args: &[&OsStr],
    env: &[(&OsStr, &OsStr)],
    cwd: &Path,
    sandbox: Sandbox,
) -> io::Result<Command> {
    let mut cmd = Command::new(program.path());
    cmd.args(args);
    let mut vars: Vec<(OsString, OsString)> = env
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    cmd.max_memory = Some(usize::try_from(sandbox.max_memory).unwrap_or(usize::MAX));
    cmd.sandboxed = sandbox.enabled;
    if sandbox.enabled {
        // CreateProcessW gives an AppContainer its own LOCALAPPDATA, TEMP
        // and TMP from the LOCALAPPDATA it is given, and fails without it
        // (ERROR_ENVVAR_NOT_FOUND).
        let local = std::env::var_os("LOCALAPPDATA").ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "LOCALAPPDATA isn't set, and a plugin's AppContainer needs it",
            )
        })?;
        vars.retain(|(k, _)| !k.eq_ignore_ascii_case("LOCALAPPDATA"));
        vars.push(("LOCALAPPDATA".into(), local));
        let profile = container()?;
        let folder = program.folder();
        // Its working folder: passing through, nothing more.
        grant(folder, &profile.sid, FILE_TRAVERSE | SYNCHRONIZE)?;
        grant(program.path(), &profile.sid, GENERIC_READ | GENERIC_EXECUTE)?;
        cmd.current_dir(folder);
        cmd.sandboxed_as = Some(profile);
    } else {
        cmd.current_dir(cwd);
    }
    cmd.env = Some(vars);
    Ok(cmd)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(args: &[&str]) -> String {
        let mut c = Command::new(r"C:\a b\p.exe");
        c.args(args);
        let w = c.command_line().expect("line");
        String::from_utf16(&w[..w.len() - 1]).expect("utf-16")
    }

    #[test]
    fn arguments_are_quoted_as_the_c_runtime_reads_them() {
        assert_eq!(line(&[]), r#""C:\a b\p.exe""#);
        assert_eq!(line(&["x", ""]), r#""C:\a b\p.exe" x """#);
        assert_eq!(line(&["a b", r#"q"t"#]), r#""C:\a b\p.exe" "a b" "q\"t""#);
        assert_eq!(line(&[r"d\"]), r#""C:\a b\p.exe" d\"#);
        assert_eq!(line(&[r"d e\"]), r#""C:\a b\p.exe" "d e\\""#);
        assert_eq!(line(&[r#"b\"q"#]), r#""C:\a b\p.exe" "b\\\"q""#);
    }

    #[test]
    fn a_nul_or_a_quoted_program_is_refused() {
        let mut c = Command::new("p.exe");
        c.args(["a\0b"]);
        assert!(c.command_line().is_err());
        assert!(Command::new("p\".exe").command_line().is_err());
    }

    #[test]
    fn the_environment_block_is_sorted_and_ends_in_two_nuls() {
        let mut c = Command::new("p.exe");
        assert_eq!(c.environment().expect("env"), None);
        c.env = Some(Vec::new());
        assert_eq!(c.environment().expect("env"), Some(vec![0, 0]));
        c.env = Some(vec![
            ("b".into(), "2".into()),
            ("A0".into(), "3".into()),
            ("A".into(), "1".into()),
        ]);
        let want: Vec<u16> = "A=1\0A0=3\0b=2\0\0".encode_utf16().collect();
        assert_eq!(c.environment().expect("env"), Some(want));
        for bad in [
            ("".into(), "v".into()),
            ("a=b".into(), "v".into()),
            ("a".into(), "v\0".into()),
        ] {
            c.env = Some(vec![bad]);
            assert!(c.environment().is_err());
        }
    }

    fn me() -> (u32, u64) {
        // SAFETY: the pseudo-handle for this process.
        (
            std::process::id(),
            created_of(unsafe { GetCurrentProcess() }).expect("times"),
        )
    }

    /// The tests that make, sweep or remove profiles run one at a time:
    /// they share the user's profiles, and a listing misses an entry that
    /// another test removes meanwhile.
    static PROFILES: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn serial() -> std::sync::MutexGuard<'static, ()> {
        PROFILES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether a profile of this name is listed. Windows may keep names
    /// in lower case.
    fn listed(name: &str) -> bool {
        monikers()
            .expect("list profiles")
            .iter()
            .any(|m| m.eq_ignore_ascii_case(name))
    }

    /// What the listing holds, for a failed assertion.
    fn listing() -> String {
        let all = monikers().expect("list profiles");
        let ours: Vec<&String> = all
            .iter()
            .filter(|m| m.to_ascii_lowercase().contains("lysis"))
            .collect();
        format!(
            "{} profiles listed; those naming lysis: {ours:?}",
            all.len()
        )
    }

    /// Make a profile named `name`, as a start would.
    fn make(name: &str) {
        let name = wide(OsStr::new(name));
        let text = wide(OsStr::new("Lysis test"));
        let mut sid: PSID = ptr::null_mut();
        // SAFETY: NUL-terminated strings and an out pointer of ours.
        let hr = unsafe {
            CreateAppContainerProfile(
                name.as_ptr(),
                text.as_ptr(),
                text.as_ptr(),
                ptr::null(),
                0,
                &raw mut sid,
            )
        };
        assert!(hr >= 0, "{}", hresult(hr));
        drop(Sid(sid));
    }

    /// Best effort: it may be gone already.
    fn delete(name: &str) {
        let name = wide(OsStr::new(name));
        // SAFETY: a NUL-terminated string of ours.
        unsafe { DeleteAppContainerProfile(name.as_ptr()) };
    }

    #[test]
    fn each_start_gets_a_profile_of_its_own_named_for_its_run_and_removed_after() {
        let _serial = serial();
        let (a, b) = (container().expect("a"), container().expect("b"));
        let name = |p: &Profile| String::from_utf16(&p.name[..p.name.len() - 1]).expect("utf-16");
        let (na, nb) = (name(&a), name(&b));
        assert_ne!(na, nb);
        let (pid, created) = me();
        for n in [&na, &nb] {
            let parsed = ProfileName::parse(n).expect("ours");
            assert_eq!((parsed.pid, parsed.created), (pid, created), "{n}");
            assert!(listed(n), "{n} isn't listed: {}", listing());
        }
        drop(a);
        drop(b);
        assert!(
            !listed(&na) && !listed(&nb),
            "a profile was left: {}",
            listing()
        );
    }

    #[test]
    fn a_run_that_is_gone_is_told_from_one_that_runs() {
        let mut child = std::process::Command::new("cmd.exe")
            .args(["/D", "/C", "exit 0"])
            .spawn()
            .expect("cmd");
        child.wait().expect("wait");
        let created = created_of(child.as_raw_handle()).expect("times");
        let (pid, mine) = me();
        assert_eq!(owner(pid, mine), Owner::Running);
        assert_eq!(owner(pid, mine - 1), Owner::Gone, "a process id used again");
        // While a handle holds the ended process its id stays taken; once
        // that is closed, the id is free (or someone else's).
        assert_eq!(owner(child.id(), created), Owner::Gone, "an ended run");
        let id = child.id();
        drop(child);
        assert_eq!(owner(id, created), Owner::Gone, "a run whose id is free");
    }

    #[test]
    fn only_profiles_whose_run_is_gone_are_swept() {
        let _serial = serial();
        let mut child = std::process::Command::new("cmd.exe")
            .args(["/D", "/C", "exit 0"])
            .spawn()
            .expect("cmd");
        child.wait().expect("wait");
        let dead = ProfileName {
            pid: child.id(),
            created: created_of(child.as_raw_handle()).expect("times"),
            unique: 0x7e57_0000_0000_0001,
        }
        .to_string();
        drop(child);
        let (pid, created) = me();
        let live = ProfileName {
            pid,
            created,
            unique: 0x7e57_0000_0000_0002,
        }
        .to_string();
        let other = format!("{PROFILE}.test-not-ours");
        for n in [&dead, &live, &other] {
            // One that a failed earlier run left would make `make` fail.
            delete(n);
            make(n);
            assert!(listed(n), "{n} isn't listed: {}", listing());
        }
        let removed = sweep_profiles().expect("sweep");
        assert!(removed >= 1, "{removed}");
        assert!(!listed(&dead), "a profile whose run is gone was kept");
        assert!(listed(&live), "a profile whose run is running was removed");
        assert!(listed(&other), "a name Lysis doesn't make was removed");
        for n in [&live, &other] {
            delete(n);
        }
    }

    #[test]
    fn removing_a_missing_profile_is_no_error() {
        let _serial = serial();
        // Whether or not an earlier build left one: the second call
        // certainly finds none.
        remove_profile().expect("remove");
        remove_profile().expect("remove again");
    }
}
