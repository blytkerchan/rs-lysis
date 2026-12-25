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
//!   the network. The profile, `Vlinder.Lysis.Plugin`, is made for the user
//!   the first time a sandboxed plugin starts; [`remove_profile`] removes
//!   it. The copy it runs and its folder are opened to that AppContainer.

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
    DUPLICATE_SAME_ACCESS, DuplicateHandle, GENERIC_EXECUTE, GENERIC_READ, GetLastError, HANDLE,
    LocalFree, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    EXPLICIT_ACCESS_W, GRANT_ACCESS, GetNamedSecurityInfoW, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT,
    SetEntriesInAclW, SetNamedSecurityInfoW, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, FreeSid, NO_INHERITANCE, PSID, SECURITY_CAPABILITIES,
};
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess, GetExitCodeProcess, INFINITE,
    InitializeProcThreadAttributeList, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_JOB_LIST, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
    PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW, UpdateProcThreadAttribute,
    WaitForSingleObject,
};

use crate::{Program, Sandbox};

/// The AppContainer profile every sandboxed plugin runs in.
pub const PROFILE: &str = "Vlinder.Lysis.Plugin";

/// `HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)`.
const ALREADY_EXISTS: i32 = 0x8007_00B7_u32.cast_signed();
/// `HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)` and `ERROR_PATH_NOT_FOUND`.
const NOT_FOUND: [i32; 2] = [0x8007_0002_u32.cast_signed(), 0x8007_0003_u32.cast_signed()];

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn last_error() -> io::Error {
    io::Error::last_os_error()
}

fn hresult(hr: i32) -> io::Error {
    io::Error::from_raw_os_error(hr)
}

/// A SID the system allocated, freed with `FreeSid`.
struct Sid(PSID);

impl Drop for Sid {
    fn drop(&mut self) {
        // SAFETY: the SID came from CreateAppContainerProfile or
        // DeriveAppContainerSidFromAppContainerName, which say to free it
        // with FreeSid, once.
        unsafe { FreeSid(self.0) };
    }
}

/// The AppContainer's SID, making its profile the first time.
fn container() -> io::Result<Sid> {
    let name = wide(OsStr::new(PROFILE));
    let display = wide(OsStr::new("Lysis plugin"));
    let about = wide(OsStr::new(
        "Lysis runs its codec plugins here, with no capabilities.",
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
    if hr == ALREADY_EXISTS {
        // SAFETY: as above.
        let hr = unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &raw mut sid) };
        if hr < 0 {
            return Err(hresult(hr));
        }
    } else if hr < 0 {
        return Err(hresult(hr));
    }
    Ok(Sid(sid))
}

/// Remove the AppContainer profile sandboxed plugins run in, if there is
/// one (for an uninstall command).
///
/// # Errors
/// When the profile exists and can't be removed.
pub fn remove_profile() -> io::Result<()> {
    let name = wide(OsStr::new(PROFILE));
    // SAFETY: a NUL-terminated string of ours.
    let hr = unsafe { DeleteAppContainerProfile(name.as_ptr()) };
    if hr < 0 && !NOT_FOUND.contains(&hr) {
        return Err(hresult(hr));
    }
    Ok(())
}

/// Give `sid` read and execute access to `path`, on top of its access list.
fn grant(path: &Path, sid: &Sid) -> io::Result<()> {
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
        grfAccessPermissions: GENERIC_READ | GENERIC_EXECUTE,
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

    /// The environment block: sorted `name=value` strings, each ending in
    /// NUL, then one more NUL; `None` for Lysis's own.
    fn environment(&self) -> Option<Vec<u16>> {
        let mut vars: Vec<Vec<u16>> = self
            .env
            .as_ref()?
            .iter()
            .map(|(k, v)| {
                let mut s: Vec<u16> = k.encode_wide().collect();
                s.push(u16::from(b'='));
                s.extend(v.encode_wide());
                s.push(0);
                s
            })
            .collect();
        vars.sort();
        let mut block: Vec<u16> = vars.concat();
        if block.is_empty() {
            block.push(0);
        }
        block.push(0);
        Some(block)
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
        if unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) } == WAIT_OBJECT_0 {
            self.status().map(Some)
        } else {
            Ok(None)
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

/// The job a plugin runs in.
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
        flags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
        info.ProcessMemoryLimit = m;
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
pub(crate) fn start(cmd: &Command, stdio: [&OwnedHandle; 3]) -> io::Result<Child> {
    let ctx =
        |what: &'static str| move |e: io::Error| io::Error::new(e.kind(), format!("{what}: {e}"));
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
    let job = job(cmd.max_memory, cmd.sandboxed).map_err(ctx("making its job object"))?;
    let jobs: [HANDLE; 1] = [job.as_raw_handle()];
    let sid = if cmd.sandboxed {
        Some(container().map_err(ctx("finding its AppContainer"))?)
    } else {
        None
    };
    let caps = SECURITY_CAPABILITIES {
        AppContainerSid: sid.as_ref().map_or(ptr::null_mut(), |s| s.0),
        Capabilities: ptr::null_mut(),
        CapabilityCount: 0,
        Reserved: 0,
    };
    let mut attrs = Attributes::new(if cmd.sandboxed { 3 } else { 2 })
        .map_err(ctx("listing its attributes"))?;
    // SAFETY: each value is the type its attribute takes and lives until
    // the end of this function, after CreateProcessW.
    let set = unsafe {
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
        if cmd.sandboxed {
            attrs.set(
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                (&raw const caps).cast(),
                size_of_val(&caps),
            )?;
        }
        Ok::<(), io::Error>(())
    };
    set.map_err(ctx("setting its attributes"))?;
    let mut si = STARTUPINFOEXW::default();
    si.StartupInfo.cb = u32::try_from(size_of::<STARTUPINFOEXW>()).unwrap_or(u32::MAX);
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = handles[0];
    si.StartupInfo.hStdOutput = handles[1];
    si.StartupInfo.hStdError = handles[2];
    si.lpAttributeList = attrs.list();
    let mut line = cmd.command_line()?;
    let env = cmd.environment();
    let cwd = cmd.cwd.as_ref().map(|d| wide(d.as_os_str()));
    let mut pi = PROCESS_INFORMATION::default();
    // SAFETY: every pointer is to a value of ours alive for the call: the
    // writable command line, the environment block, the working folder,
    // the startup information with its attribute list, and `pi`. Handles
    // are inherited, but only the three the list names.
    let ok = unsafe {
        CreateProcessW(
            ptr::null(),
            line.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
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
    cmd.env = Some(
        env.iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
    );
    cmd.max_memory = Some(usize::try_from(sandbox.max_memory).unwrap_or(usize::MAX));
    cmd.sandboxed = sandbox.enabled;
    if sandbox.enabled {
        // CreateProcessW sets an AppContainer's own LOCALAPPDATA from the
        // one it is given, and fails without it (ERROR_ENVVAR_NOT_FOUND).
        if let (Some(vars), Some(v)) = (cmd.env.as_mut(), std::env::var_os("LOCALAPPDATA")) {
            vars.push(("LOCALAPPDATA".into(), v));
        }
        let sid = container()?;
        let folder = program.path().parent().unwrap_or(program.path());
        grant(folder, &sid)?;
        grant(program.path(), &sid)?;
        cmd.current_dir(folder);
    } else {
        cmd.current_dir(cwd);
    }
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
        assert_eq!(c.environment(), None);
        c.env = Some(Vec::new());
        assert_eq!(c.environment(), Some(vec![0, 0]));
        c.env = Some(vec![("B".into(), "2".into()), ("A".into(), "1".into())]);
        let want: Vec<u16> = "A=1\0B=2\0\0".encode_utf16().collect();
        assert_eq!(c.environment(), Some(want));
    }

    #[test]
    fn removing_a_missing_profile_is_no_error() {
        // Whether or not a sandboxed plugin ran on this machine before.
        remove_profile().expect("remove");
    }
}
