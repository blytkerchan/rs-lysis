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
/// and its security descriptor, and why some couldn't be read, if that
/// happened.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Extras {
    pub xattrs: Attributes,
    pub win_security: Option<Vec<u8>>,
    pub xattrs_unread: Option<String>,
    pub security_unread: Option<String>,
}

/// Extended attributes, as names and values.
pub type Attributes = Vec<(Vec<u8>, Vec<u8>)>;

/// Fills a buffer with a list of names and says how much it filled.
type ListFn<'a> = &'a dyn Fn(&mut Vec<u8>) -> std::io::Result<usize>;
/// Fills a buffer with the value of the named attribute.
type GetFn<'a> = &'a dyn Fn(&[u8], &mut Vec<u8>) -> std::io::Result<usize>;

/// The extended attributes, or security descriptor, of what is at `path`,
/// never following a link, even one swapped in after the walk looked
/// (`link` says the walk found one).
#[must_use]
pub fn at(path: &Path, link: bool) -> Extras {
    imp::at(path, link)
}

/// The extended attributes, or security descriptor, of the open `file`.
#[must_use]
pub fn of(file: &fs::File) -> Extras {
    imp::of(file)
}

/// Every attribute that `list` names and `get` reads. One that goes away
/// between the two is left out quietly, and so is every one on a file
/// system without them; one that can't be read for any other reason is
/// left out too, and the first such reason given, so a backup never loses
/// an access list unnoticed. `list` and `get` fill
/// the buffer they are given and say how much they filled, or give
/// `ERANGE` when it is too small.
fn read(list: ListFn<'_>, get: GetFn<'_>) -> (Attributes, Option<String>) {
    let names = match grown(&|buf| list(buf)) {
        Ok(names) => names,
        Err(e) if quiet(&e) => return (Vec::new(), None),
        Err(e) => return (Vec::new(), Some(format!("couldn't be read: {e}"))),
    };
    let mut got = Vec::new();
    let mut why = None;
    for name in names.split(|b| *b == 0).filter(|n| !n.is_empty()) {
        match grown(&|buf| get(name, buf)) {
            Ok(value) => got.push((name.to_vec(), value)),
            Err(e) if quiet(&e) => {}
            Err(e) => {
                let shown = String::from_utf8_lossy(name);
                why.get_or_insert_with(|| format!("{shown:?} couldn't be read: {e}"));
            }
        }
    }
    (got, why)
}

/// Whether `e` only says there is nothing to read: no extended attributes
/// on this file system, or one that went away.
fn quiet(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(n) if n == NOT_SUPPORTED || n == NO_DATA)
}

/// What `fill` gives in a buffer of [`FIRST`] octets, or of [`LARGEST`]
/// when that is too small.
fn grown(fill: ListFn<'_>) -> std::io::Result<Vec<u8>> {
    let mut last = None;
    for size in [FIRST, LARGEST] {
        let mut buf = vec![0; size];
        match fill(&mut buf) {
            Ok(n) => {
                buf.truncate(n);
                return Ok(buf);
            }
            Err(e) if e.raw_os_error() == Some(ERANGE) => last = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| std::io::Error::from_raw_os_error(ERANGE)))
}

/// Enough for most lists and values.
const FIRST: usize = 4096;
/// Linux's largest list of names and largest value (`XATTR_LIST_MAX`,
/// `XATTR_SIZE_MAX`).
const LARGEST: usize = 64 * 1024;

/// `ERANGE`: the buffer was too small; `ENOTSUP` and `ENODATA`.
#[cfg(any(target_os = "linux", target_os = "android"))]
const ERANGE: i32 = rustix::io::Errno::RANGE.raw_os_error();
#[cfg(any(target_os = "linux", target_os = "android"))]
const NOT_SUPPORTED: i32 = rustix::io::Errno::NOTSUP.raw_os_error();
#[cfg(any(target_os = "linux", target_os = "android"))]
const NO_DATA: i32 = rustix::io::Errno::NODATA.raw_os_error();

/// Linux's numbers, for the tests elsewhere; nothing reads attributes
/// there.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const ERANGE: i32 = 34;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const NOT_SUPPORTED: i32 = 95;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const NO_DATA: i32 = 61;

/// What kind of extended attribute a name is, for `--xattrs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The `user.` namespace: `--xattrs user` and `all`.
    User,
    /// A POSIX access list, which sets the permission bits too: `all`, and
    /// only when the bits are set exactly.
    AccessList,
    /// An SELinux label: `all`.
    Label,
    /// Anything else (a file capability, `trusted.`, the rest of
    /// `security.` and `system.`), which can grant privileges: `all`, and
    /// only as the set-id bits are (Ronald, 2027-01-01: "Like set-id
    /// bits").
    Privileged,
    /// An overlay file system's own (`user.overlay.`, `trusted.overlay.`),
    /// which can point a layer at other files: never set back.
    Overlay,
}

/// What kind of extended attribute `name` is.
#[must_use]
pub fn kind(name: &str) -> Kind {
    match name {
        "system.posix_acl_access" | "system.posix_acl_default" => Kind::AccessList,
        "security.selinux" => Kind::Label,
        n if n.starts_with("user.overlay.") || n.starts_with("trusted.overlay.") => Kind::Overlay,
        n if n.starts_with("user.") => Kind::User,
        _ => Kind::Privileged,
    }
}

/// Set the extended attribute `name` to `value` on the open `file`.
///
/// # Errors
/// The system's error, such as when it has no such namespace.
pub fn set(file: &fs::File, name: &str, value: &[u8]) -> std::io::Result<()> {
    imp::set(file, name, value)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod imp {
    use std::fs;
    use std::path::Path;

    use rustix::fs::XattrFlags;

    use super::{Extras, read};

    fn io(e: rustix::io::Errno) -> std::io::Error {
        e.into()
    }

    /// By path, always through the `l` calls: they read a link's own
    /// attributes and a file's alike, so a file swapped for a link after
    /// the walk looked never lends this entry its target's.
    pub fn at(path: &Path, _link: bool) -> Extras {
        let list = |buf: &mut Vec<u8>| rustix::fs::llistxattr(path, buf).map_err(io);
        let get =
            |name: &[u8], buf: &mut Vec<u8>| rustix::fs::lgetxattr(path, name, buf).map_err(io);
        let (xattrs, xattrs_unread) = read(&list, &get);
        Extras {
            xattrs,
            xattrs_unread,
            ..Extras::default()
        }
    }

    pub fn of(file: &fs::File) -> Extras {
        let list = |buf: &mut Vec<u8>| rustix::fs::flistxattr(file, buf).map_err(io);
        let get =
            |name: &[u8], buf: &mut Vec<u8>| rustix::fs::fgetxattr(file, name, buf).map_err(io);
        let (xattrs, xattrs_unread) = read(&list, &get);
        Extras {
            xattrs,
            xattrs_unread,
            ..Extras::default()
        }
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

    /// A link's own descriptor isn't recorded: a reader refuses one.
    pub fn at(path: &Path, link: bool) -> Extras {
        if link {
            return Extras::default();
        }
        descriptor(lysis_winacl::security_descriptor_at(path))
    }

    pub fn of(file: &fs::File) -> Extras {
        descriptor(lysis_winacl::security_descriptor_of(file))
    }

    /// The descriptor `read` gave. One with no owner, group or access
    /// list is what a volume without access lists (FAT, exFAT) gives, so
    /// it is left out quietly, as Linux leaves out attributes on a file
    /// system without them.
    fn descriptor(read: std::io::Result<Vec<u8>>) -> Extras {
        match read {
            Ok(sd) if crate::winsd::problem(&sd).is_some_and(|p| p.starts_with("it has no ")) => {
                Extras::default()
            }
            Ok(sd) => Extras {
                win_security: Some(sd),
                ..Extras::default()
            },
            Err(e) => Extras {
                security_unread: Some(format!("couldn't be read: {e}")),
                ..Extras::default()
            },
        }
    }

    pub fn set(_file: &fs::File, _name: &str, _value: &[u8]) -> std::io::Result<()> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
mod imp {
    use std::fs;
    use std::path::Path;

    use super::Extras;

    pub fn at(_path: &Path, _link: bool) -> Extras {
        Extras::default()
    }

    pub fn of(_file: &fs::File) -> Extras {
        Extras::default()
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
    fn reads_grow_and_say_what_failed() {
        let calls = std::cell::Cell::new(0);
        let list = |buf: &mut Vec<u8>| {
            calls.set(calls.get() + 1);
            if buf.len() < 5000 {
                return Err(std::io::Error::from_raw_os_error(ERANGE));
            }
            buf[..17].copy_from_slice(b"user.a\0user.gone\0");
            Ok(17)
        };
        let get = |name: &[u8], buf: &mut Vec<u8>| match name {
            b"user.a" => {
                buf[..2].copy_from_slice(b"hi");
                Ok(2)
            }
            b"user.gone" => Err(std::io::Error::from_raw_os_error(NO_DATA)),
            _ => Err(std::io::Error::from_raw_os_error(13)),
        };
        let hi = vec![(b"user.a".to_vec(), b"hi".to_vec())];
        assert_eq!(read(&list, &get), (hi.clone(), None));
        assert_eq!(calls.get(), 2);
        let never = |_: &mut Vec<u8>| Err(std::io::Error::from_raw_os_error(ERANGE));
        let (none, why) = read(&never, &get);
        assert!(none.is_empty());
        assert!(why.expect("said").contains("couldn't be read"));
        let unsupported = |_: &mut Vec<u8>| Err(std::io::Error::from_raw_os_error(NOT_SUPPORTED));
        assert_eq!(read(&unsupported, &get), (Vec::new(), None));
        let denied = |buf: &mut Vec<u8>| {
            buf[..16].copy_from_slice(b"user.no!\0user.a\0");
            Ok(16)
        };
        let (kept, why) = read(&denied, &get);
        assert_eq!(kept, hi, "the rest is still read");
        assert!(why.expect("said").contains("\"user.no!\" couldn't be read"));
    }

    #[test]
    fn kinds_follow_the_namespace() {
        assert_eq!(kind("user.x"), Kind::User);
        assert_eq!(kind("system.posix_acl_access"), Kind::AccessList);
        assert_eq!(kind("system.posix_acl_default"), Kind::AccessList);
        assert_eq!(kind("security.selinux"), Kind::Label);
        assert_eq!(kind("user.overlay.opaque"), Kind::Overlay);
        assert_eq!(kind("trusted.overlay.redirect"), Kind::Overlay);
        for n in [
            "security.capability",
            "trusted.x",
            "security.SMACK64EXEC",
            "system.nfs4_acl",
        ] {
            assert_eq!(kind(n), Kind::Privileged, "{n}");
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn attributes_are_read_and_set() {
        let d = tempfile::tempdir().expect("dir");
        let p = d.path().join("f");
        fs::write(&p, b"x").expect("write");
        let f = fs::OpenOptions::new().write(true).open(&p).expect("open");
        assert!(set(&f, "nowhere.x", b"v").is_err());
        if set(&f, "user.lysis", b"v").is_err() {
            return; // a file system without user attributes
        }
        // Only user. ones: an SELinux host labels everything.
        let users = |e: Extras| -> Attributes {
            e.xattrs
                .into_iter()
                .filter(|(n, _)| n.starts_with(b"user."))
                .collect()
        };
        let by_path = at(&p, false);
        assert_eq!(by_path.xattrs_unread, None);
        assert_eq!(
            users(by_path.clone()),
            [(b"user.lysis".to_vec(), b"v".to_vec())]
        );
        assert_eq!(users(of(&f)), users(by_path));
        let l = d.path().join("l");
        std::os::unix::fs::symlink("f", &l).expect("link");
        assert_eq!(
            users(at(&l, false)),
            Vec::new(),
            "a link's own, not its file's"
        );
    }
}
