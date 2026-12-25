//! The checked copy of a plugin's program: copied once, then read back for
//! its digest, and the only file the plugin is ever started from.
//!
//! - On Linux the copy is a sealed `memfd` (no writes, no growing or
//!   shrinking), run with `execveat`, so it has no path anyone could swap.
//! - Elsewhere it is a file in a new folder that only the current user can
//!   open, kept open while it lives (on Windows without sharing writes or
//!   deletes), and the folder is removed when the copy is dropped.
//!
//! The digest is taken from the copy itself, after the copy is sealed or
//! reopened read-only, so the octets checked are the octets run.

use std::fs::File;
use std::io::{self, Read, Write};

/// How much is moved at a time.
const BLOCK: usize = 64 << 10;

/// The checked copy of a plugin's program.
#[derive(Debug)]
pub struct Program {
    #[cfg(target_os = "linux")]
    fd: std::os::fd::OwnedFd,
    /// The file name it is started as: its first argument.
    name: String,
    #[cfg(not(target_os = "linux"))]
    folder: std::path::PathBuf,
    #[cfg(not(target_os = "linux"))]
    path: std::path::PathBuf,
    /// Held open, so the copy stays as it was read.
    #[cfg(not(target_os = "linux"))]
    _held: File,
}

/// Copy at most `max` octets from `src` to `out`.
fn copy_limited(src: &mut File, out: &mut dyn Write, max: u64) -> io::Result<()> {
    let mut buf = vec![0; BLOCK];
    let mut total: u64 = 0;
    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            return out.flush();
        }
        total = total.saturating_add(n as u64);
        if total > max {
            return Err(io::Error::other(format!(
                "it is larger than {max} octets (max-plugin-program)"
            )));
        }
        out.write_all(&buf[..n])?;
    }
}

/// Whether `f` is a statically linked ELF program: an ELF file that names
/// no program interpreter (`PT_INTERP`), so it loads no library a sandbox
/// would have to let it open.
#[cfg(target_os = "linux")]
fn static_elf(f: &File) -> io::Result<()> {
    const PT_INTERP: u32 = 3;
    let bad = |why: &str| io::Error::new(io::ErrorKind::InvalidData, why.to_owned());
    let mut h = [0u8; 64];
    let n = rustix::io::pread(f, &mut h, 0)?;
    if n < 52 || h[..4] != *b"\x7fELF" {
        return Err(bad("it isn't an ELF program"));
    }
    let wide = h[4] == 2;
    let big = h[5] == 2;
    let int = |b: &[u8]| -> u64 {
        let mut v = 0u64;
        for (i, x) in b.iter().enumerate() {
            let shift = if big { (b.len() - 1 - i) * 8 } else { i * 8 };
            v |= u64::from(*x) << shift;
        }
        v
    };
    let (phoff, entsize, count) = if wide {
        if n < 64 {
            return Err(bad("it isn't an ELF program"));
        }
        (
            int(&h[0x20..0x28]),
            int(&h[0x36..0x38]),
            int(&h[0x38..0x3a]),
        )
    } else {
        (
            int(&h[0x1c..0x20]),
            int(&h[0x2a..0x2c]),
            int(&h[0x2c..0x2e]),
        )
    };
    if entsize < 4 {
        return Err(bad("its ELF program headers are damaged"));
    }
    let mut ty = [0u8; 4];
    for i in 0..count {
        let at = phoff.saturating_add(i.saturating_mul(entsize));
        if rustix::io::pread(f, &mut ty, at)? != 4 {
            return Err(bad("its ELF program headers are damaged"));
        }
        if u32::try_from(int(&ty)).unwrap_or(0) == PT_INTERP {
            return Err(bad(
                "it isn't statically linked: it names a program interpreter, and plugins must load no libraries",
            ));
        }
    }
    Ok(())
}

/// Feed all of `f`, from where it stands, to `seen`.
fn read_back(f: &mut dyn Read, seen: &mut dyn FnMut(&[u8])) -> io::Result<()> {
    let mut buf = vec![0; BLOCK];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        seen(&buf[..n]);
    }
}

impl Program {
    /// Copy at most `max` octets of `src`, the program, as `name`, and pass
    /// every octet of the finished copy to `seen` (for its digest).
    ///
    /// # Errors
    /// When the program is larger than `max`, or can't be read or copied.
    #[cfg(target_os = "linux")]
    pub fn copy(
        mut src: File,
        name: &str,
        max: u64,
        seen: &mut dyn FnMut(&[u8]),
    ) -> io::Result<Self> {
        use rustix::fs::{MemfdFlags, SealFlags, fcntl_add_seals, memfd_create};
        use std::io::{Seek, SeekFrom};
        let flags = MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING;
        // Since Linux 6.3 a memfd that will be run says so; before, the flag
        // is unknown and every memfd may be run.
        let fd = match memfd_create(name, flags | MemfdFlags::EXEC) {
            Err(rustix::io::Errno::INVAL) => memfd_create(name, flags)?,
            Err(rustix::io::Errno::ACCESS) => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "this system allows no memfd to be run (vm.memfd_noexec is 2), and Lysis runs a plugin only from a sealed copy",
                ));
            }
            r => r?,
        };
        // Never on standard input, output or error, which the child's pipes
        // replace before it runs the copy (when Lysis started with one of
        // them closed).
        let fd = if std::os::fd::AsRawFd::as_raw_fd(&fd) < 3 {
            rustix::io::fcntl_dupfd_cloexec(&fd, 3)?
        } else {
            fd
        };
        let mut f = File::from(fd);
        copy_limited(&mut src, &mut f, max)?;
        fcntl_add_seals(
            &f,
            SealFlags::SEAL | SealFlags::WRITE | SealFlags::SHRINK | SealFlags::GROW,
        )?;
        f.seek(SeekFrom::Start(0))?;
        read_back(&mut f, seen)?;
        static_elf(&f)?;
        Ok(Self {
            fd: f.into(),
            name: name.to_owned(),
        })
    }

    /// Copy at most `max` octets of `src`, the program, as `name`, and pass
    /// every octet of the finished copy to `seen` (for its digest).
    ///
    /// # Errors
    /// When the program is larger than `max`, or can't be read or copied.
    #[cfg(not(target_os = "linux"))]
    pub fn copy(
        mut src: File,
        name: &str,
        max: u64,
        seen: &mut dyn FnMut(&[u8]),
    ) -> io::Result<Self> {
        let folder = private_folder()?;
        let path = folder.join(name);
        let made = (|| {
            let mut out = std::fs::OpenOptions::new();
            out.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut out, 0o700);
            copy_limited(&mut src, &mut out.open(&path)?, max)?;
            #[cfg(unix)]
            std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o500))?;
            let mut held = std::fs::OpenOptions::new();
            held.read(true);
            // Others may read it (the system, to run it), never write or
            // delete it while it is held.
            #[cfg(windows)]
            std::os::windows::fs::OpenOptionsExt::share_mode(&mut held, 1);
            let mut held = held.open(&path)?;
            read_back(&mut held, seen)?;
            Ok(held)
        })();
        match made {
            Ok(held) => Ok(Self {
                name: name.to_owned(),
                folder,
                path,
                _held: held,
            }),
            Err(e) => {
                let _ = std::fs::remove_dir_all(&folder);
                Err(e)
            }
        }
    }

    /// The file name it is started as.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The sealed memfd.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn fd(&self) -> std::os::fd::BorrowedFd<'_> {
        std::os::fd::AsFd::as_fd(&self.fd)
    }

    /// The folder the copy is in, which holds nothing else.
    #[cfg(not(target_os = "linux"))]
    #[must_use]
    pub fn folder(&self) -> &std::path::Path {
        &self.folder
    }

    /// Where the copy is.
    #[cfg(not(target_os = "linux"))]
    #[must_use]
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }
}

#[cfg(not(target_os = "linux"))]
impl Drop for Program {
    fn drop(&mut self) {
        // Best effort: on Windows a copy still running can't be removed.
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

/// A new folder in the temporary folder that only the current user can
/// open (on Windows, the user's own temporary folder, which inherits its
/// access list from the user's profile).
#[cfg(not(target_os = "linux"))]
fn private_folder() -> io::Result<std::path::PathBuf> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let base = std::env::temp_dir();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let mut last = None;
    for _ in 0..16 {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!(
            "lysis-plugin-{}-{stamp:08x}-{n}",
            std::process::id()
        ));
        #[cfg(unix)]
        let b = {
            let mut b = std::fs::DirBuilder::new();
            std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
            b
        };
        #[cfg(not(unix))]
        let b = std::fs::DirBuilder::new();
        match b.create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => last = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::other("no free folder name")))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    fn source(bytes: &[u8]) -> File {
        let mut f = tempfile_in_target();
        f.write_all(bytes).expect("write");
        std::io::Seek::rewind(&mut f).expect("rewind");
        f
    }

    fn tempfile_in_target() -> File {
        let p = std::env::temp_dir().join(format!(
            "lysis-spawn-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&p)
            .expect("open");
        let _ = std::fs::remove_file(&p);
        f
    }

    #[test]
    fn the_copy_is_read_back_whole() {
        let mut seen = Vec::new();
        let program = elf(1, true);
        let p = Program::copy(source(&program), "prog", 1000, &mut |b| {
            seen.extend_from_slice(b);
        })
        .expect("copy");
        assert_eq!(seen, program);
        assert_eq!(p.name(), "prog");
    }

    #[test]
    fn a_program_past_the_limit_is_refused() {
        let e = Program::copy(source(b"program"), "prog", 3, &mut |_| {}).expect_err("big");
        assert!(e.to_string().contains("larger than 3 octets"), "{e}");
    }

    /// A 64-bit little-endian ELF header with one program header of type
    /// `ty`, or a 32-bit big-endian one.
    fn elf(ty: u32, wide: bool) -> Vec<u8> {
        let mut h = vec![0u8; 64];
        h[..4].copy_from_slice(b"\x7fELF");
        if wide {
            h[4] = 2;
            h[5] = 1;
            h[0x20] = 64;
            h[0x36] = 56;
            h[0x38] = 1;
            let mut ph = vec![0u8; 56];
            ph[..4].copy_from_slice(&ty.to_le_bytes());
            h.extend(ph);
        } else {
            h[4] = 1;
            h[5] = 2;
            h[0x1f] = 64;
            h[0x2b] = 32;
            h[0x2d] = 1;
            let mut ph = vec![0u8; 32];
            ph[..4].copy_from_slice(&ty.to_be_bytes());
            h.extend(ph);
        }
        h
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn only_static_elf_programs_are_copied() {
        let copy = |b: &[u8]| Program::copy(source(b), "prog", 1000, &mut |_| {});
        copy(&elf(1, true)).expect("static, 64-bit");
        copy(&elf(1, false)).expect("static, 32-bit");
        for (bytes, why) in [
            (elf(3, true), "isn't statically linked"),
            (elf(3, false), "isn't statically linked"),
            (b"#!/bin/sh\n".to_vec(), "isn't an ELF program"),
            (elf(1, true)[..60].to_vec(), "isn't an ELF program"),
            (elf(1, true)[..66].to_vec(), "damaged"),
        ] {
            let e = copy(&bytes).expect_err(why);
            assert!(e.to_string().contains(why), "{e}");
        }
        let mut tiny = elf(1, true);
        tiny[0x36] = 2;
        assert!(
            copy(&tiny)
                .expect_err("entsize")
                .to_string()
                .contains("damaged")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_linux_copy_is_sealed() {
        let p = Program::copy(source(&elf(1, true)), "prog", 1000, &mut |_| {}).expect("copy");
        let seals = rustix::fs::fcntl_get_seals(p.fd()).expect("seals");
        assert!(seals.contains(rustix::fs::SealFlags::WRITE | rustix::fs::SealFlags::SEAL));
    }
}
