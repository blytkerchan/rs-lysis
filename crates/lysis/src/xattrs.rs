//! Reading and setting extended attributes, and on Windows the security
//! descriptor, for `record-metadata` and `--xattrs`.
//!
//! On Unix, through `rustix`'s `*listxattr`, `*getxattr` and `fsetxattr`:
//! a file system without extended attributes simply has none. POSIX ACLs
//! are two of them (`system.posix_acl_access`, `system.posix_acl_default`).
//! On Windows, through `lysis-winacl`: the owner, group and access list.

use std::fs;
use std::path::Path;

/// What is read of one entry: its extended attributes (name and value)
/// and its security descriptor.
pub type Extras = (Vec<(Vec<u8>, Vec<u8>)>, Option<Vec<u8>>);

/// Fills a buffer with a list of names and says how much it filled.
type ListFn<'a> = &'a dyn Fn(&mut Vec<u8>) -> std::io::Result<usize>;
/// Fills a buffer with the value of the named attribute.
type GetFn<'a> = &'a dyn Fn(&[u8], &mut Vec<u8>) -> std::io::Result<usize>;

/// How many times a read is tried again when an attribute grows between
/// asking its size and reading it.
const TRIES: usize = 4;

/// The extended attributes, or security descriptor, of what is at `path`,
/// never following a link (`link` says it is one).
#[must_use]
pub fn at(path: &Path, link: bool) -> Extras {
    imp::at(path, link)
}

/// The extended attributes, or security descriptor, of the open `file`.
#[must_use]
pub fn of(file: &fs::File) -> Extras {
    imp::of(file)
}

/// Every attribute that `list` names and `get` reads, each read at most
/// [`TRIES`] times; one that goes away on the way is left out. `list` and
/// `get` fill the buffer they are given and say how much they filled, or
/// give `ERANGE` when it is too small.
fn read(list: ListFn<'_>, get: GetFn<'_>) -> Vec<(Vec<u8>, Vec<u8>)> {
    let Some(names) = grown(&|buf| list(buf)) else {
        return Vec::new();
    };
    names
        .split(|b| *b == 0)
        .filter(|n| !n.is_empty())
        .filter_map(|name| Some((name.to_vec(), grown(&|buf| get(name, buf))?)))
        .collect()
}

/// What `fill` gives, growing its buffer when it says `ERANGE`, at most
/// [`TRIES`] times; none on any other error.
fn grown(fill: ListFn<'_>) -> Option<Vec<u8>> {
    /// Enough for most lists and values; a larger one grows.
    const FIRST: usize = 4096;
    /// Linux's largest value, past which no read grows.
    const LARGEST: usize = 64 * 1024 * 16;
    let mut size = FIRST;
    for _ in 0..TRIES {
        let mut buf = vec![0; size];
        match fill(&mut buf) {
            Ok(n) => {
                buf.truncate(n);
                return Some(buf);
            }
            Err(e) if e.raw_os_error() == Some(ERANGE) && size < LARGEST => size *= 16,
            Err(_) => return None,
        }
    }
    None
}

/// `ERANGE`: the buffer was too small.
#[cfg(unix)]
const ERANGE: i32 = rustix::io::Errno::RANGE.raw_os_error();

/// No `ERANGE` here.
#[cfg(not(unix))]
const ERANGE: i32 = 34;

/// Whether an extended attribute named `name` is set back with `--xattrs`
/// `user`: only the `user.` namespace.
#[must_use]
pub fn is_user(name: &str) -> bool {
    name.starts_with("user.")
}

/// The name of a file capability, which `--xattrs all` sets back only as
/// the set-id bits are (Ronald, 2027-01-01: "Like set-id bits").
pub const CAPABILITY: &str = "security.capability";

/// Set the extended attribute `name` to `value` on the open `file`.
///
/// # Errors
/// The system's error, such as when it has no such namespace.
pub fn set(file: &fs::File, name: &str, value: &[u8]) -> std::io::Result<()> {
    imp::set(file, name, value)
}

#[cfg(unix)]
mod imp {
    use std::fs;
    use std::path::Path;

    use rustix::fs::XattrFlags;

    use super::{Extras, read};

    fn io(e: rustix::io::Errno) -> std::io::Error {
        e.into()
    }

    pub fn at(path: &Path, link: bool) -> Extras {
        let list = |buf: &mut Vec<u8>| {
            if link {
                rustix::fs::llistxattr(path, buf).map_err(io)
            } else {
                rustix::fs::listxattr(path, buf).map_err(io)
            }
        };
        let get = |name: &[u8], buf: &mut Vec<u8>| {
            if link {
                rustix::fs::lgetxattr(path, name, buf).map_err(io)
            } else {
                rustix::fs::getxattr(path, name, buf).map_err(io)
            }
        };
        (read(&list, &get), None)
    }

    pub fn of(file: &fs::File) -> Extras {
        let list = |buf: &mut Vec<u8>| rustix::fs::flistxattr(file, buf).map_err(io);
        let get =
            |name: &[u8], buf: &mut Vec<u8>| rustix::fs::fgetxattr(file, name, buf).map_err(io);
        (read(&list, &get), None)
    }

    pub fn set(file: &fs::File, name: &str, value: &[u8]) -> std::io::Result<()> {
        rustix::fs::fsetxattr(file, name, value, XattrFlags::empty()).map_err(io)
    }
}

#[cfg(windows)]
mod imp {
    use std::fs;
    use std::path::Path;

    use super::Extras;

    pub fn at(path: &Path, link: bool) -> Extras {
        // A link's own descriptor isn't read: opening it by path would
        // reach what it points to.
        let sd = (!link)
            .then(|| lysis_winacl::security_descriptor_at(path).ok())
            .flatten();
        (Vec::new(), sd)
    }

    pub fn of(file: &fs::File) -> Extras {
        (Vec::new(), lysis_winacl::security_descriptor_of(file).ok())
    }

    pub fn set(_file: &fs::File, _name: &str, _value: &[u8]) -> std::io::Result<()> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    use std::fs;
    use std::path::Path;

    use super::Extras;

    pub fn at(_path: &Path, _link: bool) -> Extras {
        (Vec::new(), None)
    }

    pub fn of(_file: &fs::File) -> Extras {
        (Vec::new(), None)
    }

    pub fn set(_file: &fs::File, _name: &str, _value: &[u8]) -> std::io::Result<()> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn reads_grow_and_give_up() {
        let calls = std::cell::Cell::new(0);
        let list = |buf: &mut Vec<u8>| {
            calls.set(calls.get() + 1);
            if buf.len() < 5000 {
                return Err(std::io::Error::from_raw_os_error(ERANGE));
            }
            buf[..8].copy_from_slice(b"user.a\0\0");
            Ok(8)
        };
        let get = |name: &[u8], buf: &mut Vec<u8>| {
            if name == b"user.a" {
                buf[..2].copy_from_slice(b"hi");
                Ok(2)
            } else {
                Err(std::io::Error::from_raw_os_error(2))
            }
        };
        assert_eq!(read(&list, &get), [(b"user.a".to_vec(), b"hi".to_vec())]);
        assert_eq!(calls.get(), 2);
        let never = |_: &mut Vec<u8>| Err(std::io::Error::from_raw_os_error(ERANGE));
        assert_eq!(read(&never, &get), Vec::new());
        let gone = |buf: &mut Vec<u8>| {
            buf[..7].copy_from_slice(b"user.b\0");
            Ok(7)
        };
        assert_eq!(read(&gone, &get), Vec::new(), "a value that went away");
        assert!(is_user("user.x"));
        assert!(!is_user("security.capability"));
    }

    #[cfg(unix)]
    #[test]
    fn attributes_are_read_and_set() {
        let d = tempfile::tempdir().expect("dir");
        let p = d.path().join("f");
        fs::write(&p, b"x").expect("write");
        let f = fs::OpenOptions::new().write(true).open(&p).expect("open");
        if set(&f, "user.lysis", b"v").is_err() {
            return; // a file system without extended attributes
        }
        let (by_path, sd) = at(&p, false);
        assert_eq!(by_path, [(b"user.lysis".to_vec(), b"v".to_vec())]);
        assert_eq!(sd, None);
        assert_eq!(of(&f).0, by_path);
        let l = d.path().join("l");
        std::os::unix::fs::symlink("f", &l).expect("link");
        assert_eq!(at(&l, true).0, Vec::new(), "a link's own, not its file's");
    }
}
