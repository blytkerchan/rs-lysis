//! Reading the config file safely. It must not be writable by anyone but
//! the current user, because it can name recipients and trusted signers
//! ("Configurable values" in `docs/design.md`).
//!
//! The file is opened once, and the checks and the read use that one open
//! file, so it can't be swapped between them. On Unix the file must be a
//! regular file owned by the current user with no group or other write
//! permission. Every folder above it, both where the path names it and
//! where it really is, must be owned by the current user or root, and
//! either have no group or other write permission or have the sticky bit
//! (as `/tmp` does, where others can't rename what they don't own). On
//! Windows the file and its folder must be owned by the current user,
//! SYSTEM or Administrators, and their access lists may grant write access
//! only to those.

use std::io::Read;
use std::path::Path;

/// The most a config file may hold. It is a fixed cap, not a setting,
/// because it guards reading the file that holds the settings.
pub const MAX_CONFIG_SIZE: u64 = 1 << 20;

/// Check that only the current user (on Windows, also SYSTEM and
/// Administrators) can change the folder `dir`, called `what` in messages,
/// or any folder above it, as for the config file; and, on Unix, that
/// nobody else can add to it.
///
/// # Errors
/// A message naming the folder and what to change.
pub fn folder_checked(dir: &Path, what: &str) -> Result<(), String> {
    imp::folder_checked(dir, what)
}

/// The text of the config file at `path`, or `None` when it doesn't exist
/// and `named` is false.
///
/// # Errors
/// A message naming the file or folder and what to change.
pub fn read_config(path: &Path, named: bool) -> Result<Option<String>, String> {
    let shown = path.display();
    let Some(file) = imp::open_checked(path, named)? else {
        return Ok(None);
    };
    let mut text = String::new();
    file.take(MAX_CONFIG_SIZE + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("{shown}: {e}"))?;
    if text.len() as u64 > MAX_CONFIG_SIZE {
        return Err(format!(
            "{shown}: a config file holds at most {MAX_CONFIG_SIZE} bytes"
        ));
    }
    Ok(Some(text))
}

#[cfg(unix)]
mod imp {
    use std::fs::{File, Metadata};
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    use rustix::fs::{Mode, OFlags};
    use rustix::io::Errno;

    pub fn open_checked(path: &Path, named: bool) -> Result<Option<File>, String> {
        open_as(path, named, rustix::process::geteuid().as_raw())
    }

    /// [`open_checked`] for the user `uid`, so a test can be someone else.
    pub fn open_as(path: &Path, named: bool, uid: u32) -> Result<Option<File>, String> {
        let shown = path.display();
        // Non-blocking, so a FIFO can't hold the open; it is refused below.
        let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let file = match rustix::fs::open(path, flags, Mode::empty()) {
            Ok(fd) => File::from(fd),
            Err(Errno::NOENT) if !named => return Ok(None),
            Err(e) => return Err(format!("{shown}: {}", std::io::Error::from(e))),
        };
        let meta = file.metadata().map_err(|e| format!("{shown}: {e}"))?;
        if !meta.is_file() {
            return Err(format!("{shown}: it isn't a regular file"));
        }
        if meta.uid() != uid {
            return Err(format!(
                "{shown}: it belongs to user {}, not you (user {uid}); lysis only reads a config file you own",
                meta.uid()
            ));
        }
        if meta.mode() & 0o022 != 0 {
            return Err(format!(
                "{shown}: others can write to it; run chmod go-w {shown}"
            ));
        }
        let named_in = path.parent().filter(|p| !p.as_os_str().is_empty());
        for dir in [
            named_in.unwrap_or(Path::new(".")).to_owned(),
            real_folder(path)?,
        ] {
            folders_safe(&dir, path, uid)?;
        }
        Ok(Some(file))
    }

    fn real_folder(path: &Path) -> Result<std::path::PathBuf, String> {
        let real = path
            .canonicalize()
            .map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(real.parent().unwrap_or(Path::new("/")).to_owned())
    }

    /// `dir` and every folder above it.
    pub fn folders_safe(dir: &Path, file: &Path, uid: u32) -> Result<(), String> {
        let above = format!("a folder above the config file {}", file.display());
        let dir = dir
            .canonicalize()
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        for d in dir.ancestors() {
            let meta = std::fs::metadata(d).map_err(|e| format!("{}: {e}", d.display()))?;
            folder_safe(d, &meta, &above, uid)?;
        }
        Ok(())
    }

    pub fn folder_checked(dir: &Path, what: &str) -> Result<(), String> {
        folder_checked_as(dir, what, rustix::process::geteuid().as_raw())
    }

    /// [`folder_checked`] for the user `uid`, so a test can be someone
    /// else. The folder itself may not be open to others even with the
    /// sticky bit, since anyone could then add to it.
    pub fn folder_checked_as(dir: &Path, what: &str, uid: u32) -> Result<(), String> {
        let shown = dir.display();
        let real = dir.canonicalize().map_err(|e| format!("{shown}: {e}"))?;
        let meta = std::fs::metadata(&real).map_err(|e| format!("{shown}: {e}"))?;
        if !meta.is_dir() {
            return Err(format!("{shown}: it isn't a folder"));
        }
        if meta.mode() & 0o022 != 0 {
            return Err(format!(
                "{shown} ({what}): others can write to it; run chmod go-w {shown}"
            ));
        }
        let above = format!("a folder above {what} {shown}");
        for d in real.ancestors() {
            let meta = std::fs::metadata(d).map_err(|e| format!("{}: {e}", d.display()))?;
            let label = if d == real {
                what.to_owned()
            } else {
                above.clone()
            };
            folder_safe(d, &meta, &label, uid)?;
        }
        Ok(())
    }

    fn folder_safe(d: &Path, meta: &Metadata, label: &str, uid: u32) -> Result<(), String> {
        let what = format!("{} ({label})", d.display());
        if meta.uid() != uid && meta.uid() != 0 {
            return Err(format!(
                "{what}: it belongs to user {}, so they could replace what is in it",
                meta.uid()
            ));
        }
        let sticky = meta.mode() & 0o1000 != 0;
        if meta.mode() & 0o022 != 0 && !sticky {
            return Err(format!(
                "{what}: others can write to it; run chmod go-w {}",
                d.display()
            ));
        }
        Ok(())
    }

    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    mod tests {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::path::PathBuf;

        use super::*;

        fn private_file() -> (tempfile::TempDir, PathBuf) {
            let d = tempfile::tempdir().expect("dir");
            fs::set_permissions(d.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
            let f = d.path().join("config.yml");
            fs::write(&f, "jobs: 1\n").expect("write");
            fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).expect("chmod");
            (d, f)
        }

        fn me() -> u32 {
            rustix::process::geteuid().as_raw()
        }

        #[test]
        fn a_private_file_passes_and_a_missing_default_is_none() {
            let (d, f) = private_file();
            assert!(open_checked(&f, true).expect("private").is_some());
            let missing = d.path().join("none.yml");
            assert!(open_checked(&missing, false).expect("default").is_none());
            let e = open_checked(&missing, true).expect_err("named");
            assert!(e.contains("none.yml"), "{e}");
        }

        #[test]
        fn group_or_other_write_is_refused_for_the_file_and_its_folders() {
            let (d, f) = private_file();
            fs::set_permissions(&f, fs::Permissions::from_mode(0o620)).expect("chmod");
            let e = open_checked(&f, true).expect_err("group write");
            assert!(
                e.contains("others can write") && e.contains("chmod go-w"),
                "{e}"
            );
            fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).expect("chmod");
            fs::set_permissions(d.path(), fs::Permissions::from_mode(0o777)).expect("chmod");
            let e = open_checked(&f, true).expect_err("folder");
            assert!(e.contains("a folder above"), "{e}");
            fs::set_permissions(d.path(), fs::Permissions::from_mode(0o1777)).expect("chmod");
            open_checked(&f, true).expect("a sticky folder is safe");
        }

        #[test]
        fn a_link_is_checked_where_it_is_and_where_it_points() {
            let (_d, f) = private_file();
            let open = tempfile::tempdir().expect("open");
            fs::set_permissions(open.path(), fs::Permissions::from_mode(0o777)).expect("chmod");
            let link = open.path().join("config.yml");
            std::os::unix::fs::symlink(&f, &link).expect("link");
            let e = open_checked(&link, true).expect_err("the link's folder");
            assert!(e.contains("a folder above"), "{e}");
            fs::set_permissions(open.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
            open_checked(&link, true).expect("both folders are private");
        }

        #[test]
        fn files_and_folders_of_another_user_are_refused() {
            let (d, f) = private_file();
            let e = open_as(&f, true, me().wrapping_add(1)).expect_err("not mine");
            assert!(e.contains("belongs to user"), "{e}");
            // A folder root owns is trusted, so this needs a user who isn't root.
            if me() != 0 {
                let e = folders_safe(d.path(), &f, me() + 1).expect_err("folder");
                assert!(e.contains("could replace"), "{e}");
            }
            folders_safe(Path::new("/"), &f, me().wrapping_add(1)).expect("root owns /");
        }

        #[test]
        fn a_fifo_or_folder_is_not_a_config_file() {
            let (d, _f) = private_file();
            let e = open_checked(d.path(), true).expect_err("folder");
            assert!(e.contains("regular file"), "{e}");
            let fifo = d.path().join("fifo");
            rustix::fs::mknodat(
                rustix::fs::CWD,
                &fifo,
                rustix::fs::FileType::Fifo,
                Mode::from_raw_mode(0o600),
                0,
            )
            .expect("mkfifo");
            let e = open_checked(&fifo, true).expect_err("fifo");
            assert!(e.contains("regular file"), "{e}");
        }

        #[test]
        fn a_folder_of_plugins_must_be_private_and_so_must_those_above() {
            let (d, _f) = private_file();
            let plugins = d.path().join("plugins");
            fs::create_dir(&plugins).expect("mkdir");
            fs::set_permissions(&plugins, fs::Permissions::from_mode(0o700)).expect("chmod");
            folder_checked(&plugins, "the plugin folder").expect("private");
            fs::set_permissions(&plugins, fs::Permissions::from_mode(0o1777)).expect("chmod");
            let e = folder_checked(&plugins, "the plugin folder").expect_err("open");
            assert!(
                e.contains("others can write") && e.contains("plugin folder"),
                "{e}"
            );
            fs::set_permissions(&plugins, fs::Permissions::from_mode(0o700)).expect("chmod");
            fs::set_permissions(d.path(), fs::Permissions::from_mode(0o777)).expect("chmod");
            let e = folder_checked(&plugins, "the plugin folder").expect_err("above");
            assert!(e.contains("a folder above the plugin folder"), "{e}");
            fs::set_permissions(d.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
            if me() != 0 {
                let e = folder_checked_as(&plugins, "the plugin folder", me() + 1)
                    .expect_err("not mine");
                assert!(e.contains("could replace"), "{e}");
            }
            let file = d.path().join("config.yml");
            let e = folder_checked(&file, "the plugin folder").expect_err("a file");
            assert!(e.contains("isn't a folder"), "{e}");
            let e = folder_checked(&d.path().join("none"), "the plugin folder").expect_err("gone");
            assert!(e.contains("none"), "{e}");
        }

        #[test]
        fn a_relative_path_checks_the_current_folder() {
            let e = open_checked(Path::new("no-such-lysis-config.yml"), true).expect_err("named");
            assert!(e.contains("no-such-lysis-config"), "{e}");
        }
    }
}

#[cfg(windows)]
mod imp {
    use std::fs::File;
    use std::path::Path;

    pub fn folder_checked(dir: &Path, what: &str) -> Result<(), String> {
        let real = dir
            .canonicalize()
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        if !real.is_dir() {
            return Err(format!("{}: it isn't a folder", dir.display()));
        }
        lysis_winacl::check_named_folder(&real, what)
    }

    pub fn open_checked(path: &Path, named: bool) -> Result<Option<File>, String> {
        let shown = path.display();
        let file = match File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !named => return Ok(None),
            Err(e) => return Err(format!("{shown}: {e}")),
        };
        let meta = file.metadata().map_err(|e| format!("{shown}: {e}"))?;
        if !meta.is_file() {
            return Err(format!("{shown}: it isn't a regular file"));
        }
        lysis_winacl::check_file(&file, path)?;
        let real = path.canonicalize().map_err(|e| format!("{shown}: {e}"))?;
        if let Some(dir) = real.parent() {
            lysis_winacl::check_folder(dir, path)?;
        }
        Ok(Some(file))
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn a_config_file_over_the_cap_is_refused() {
        let d = tempfile::tempdir().expect("dir");
        let f = d.path().join("big.yml");
        let big = "#".repeat(usize::try_from(MAX_CONFIG_SIZE).expect("small") + 1);
        std::fs::write(&f, big).expect("write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700))
                .expect("chmod");
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        }
        let e = read_config(&f, true).expect_err("big");
        assert!(e.contains("at most"), "{e}");
        std::fs::write(&f, "jobs: 1\n").expect("write");
        assert_eq!(
            read_config(&f, true).expect("ok").as_deref(),
            Some("jobs: 1\n")
        );
        assert!(
            read_config(&d.path().join("none"), false)
                .expect("none")
                .is_none()
        );
    }
}
