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

/// Check the plugin folder `dir` as the config file is checked, and return
/// where it really is, for reading it from there: only the current user (on
/// Windows, also SYSTEM and Administrators) may change it, any folder above
/// it (where the path names it and where a link really leads), each folder
/// in it, or any file in those; and, on Unix, nobody else may add to it.
///
/// # Errors
/// A message naming the folder or file and what to change.
pub fn plugin_dir_checked(dir: &Path) -> Result<std::path::PathBuf, String> {
    imp::plugin_dir_checked(dir)
}

/// The contents of a file the config names, such as a CRL or a root
/// certificate, checked as the config file is (a regular file only the
/// current user may change, in folders only they may change), up to `max`
/// octets.
///
/// # Errors
/// A message naming the file and what to change.
pub fn read_private(path: &Path, max: u64) -> Result<Vec<u8>, String> {
    let shown = path.display();
    // A named file that is missing is an error, never `None`.
    let file = imp::open_checked(path, true)?.expect("a named file is found or refused");
    let mut data = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut data)
        .map_err(|e| format!("{shown}: {e}"))?;
    if data.len() as u64 > max {
        return Err(format!("{shown}: it holds more than {max} bytes"));
    }
    Ok(data)
}

/// The contents of the secret file at `path`, such as a password, up to
/// `max` octets: checked as the config file is, and readable by no one but
/// the current user (on Windows, also SYSTEM and Administrators). The
/// buffer is wiped when dropped.
///
/// # Errors
/// A message naming the file and what to change.
pub fn read_secret(path: &Path, max: u64) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    let shown = path.display();
    let file = imp::open_secret(path)?;
    // Room for it all at once, so no copy is left behind as it grows.
    let room = usize::try_from(max + 1).unwrap_or(usize::MAX);
    let mut data = zeroize::Zeroizing::new(Vec::with_capacity(room));
    file.take(max + 1)
        .read_to_end(&mut data)
        .map_err(|e| format!("{shown}: {e}"))?;
    if data.len() as u64 > max {
        return Err(format!("{shown}: it holds more than {max} bytes"));
    }
    Ok(data)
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
    use std::path::{Path, PathBuf};

    use rustix::fs::{Mode, OFlags};
    use rustix::io::Errno;

    pub fn open_checked(path: &Path, named: bool) -> Result<Option<File>, String> {
        open_as(path, named, rustix::process::geteuid().as_raw())
    }

    pub fn open_secret(path: &Path) -> Result<File, String> {
        open_secret_as(path, rustix::process::geteuid().as_raw())
    }

    /// [`open_secret`] for the user `uid`: checked as a named config file
    /// is, and with no read permission for its group or others.
    pub fn open_secret_as(path: &Path, uid: u32) -> Result<File, String> {
        let shown = path.display();
        let file = open_as(path, true, uid)?.expect("a named file is found or refused");
        let meta = file.metadata().map_err(|e| format!("{shown}: {e}"))?;
        if meta.mode() & 0o044 != 0 {
            return Err(format!(
                "{shown}: others can read it; run chmod go-r {shown}"
            ));
        }
        Ok(file)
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
                "{shown}: it belongs to user {}, not you (user {uid}); lysis only reads such a file when it is yours",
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

    pub fn plugin_dir_checked(dir: &Path) -> Result<PathBuf, String> {
        plugin_dir_checked_as(dir, rustix::process::geteuid().as_raw())
    }

    /// Whether `meta` is owned by `uid` or root, and writable by no one
    /// else; the error for `what` otherwise.
    fn private(meta: &Metadata, what: &str, uid: u32) -> Result<(), String> {
        if meta.uid() != uid && meta.uid() != 0 {
            return Err(format!(
                "{what}: it belongs to user {}, not you (user {uid})",
                meta.uid()
            ));
        }
        if meta.mode() & 0o022 != 0 {
            return Err(format!(
                "{what}: others can write to it; run chmod go-w on it"
            ));
        }
        Ok(())
    }

    /// [`plugin_dir_checked`] for the user `uid`, so a test can be someone
    /// else. The folder itself may not be open to others even with the
    /// sticky bit, since anyone could then add to it.
    pub fn plugin_dir_checked_as(dir: &Path, uid: u32) -> Result<PathBuf, String> {
        let shown = dir.display();
        let real = dir.canonicalize().map_err(|e| format!("{shown}: {e}"))?;
        let meta = std::fs::metadata(&real).map_err(|e| format!("{shown}: {e}"))?;
        if !meta.is_dir() {
            return Err(format!("{shown}: it isn't a folder"));
        }
        private(&meta, &format!("{shown} (the plugin folder)"), uid)?;
        let above = format!("a folder above the plugin folder {shown}");
        // Where it really is, and every folder that holds a link on the way
        // the path names it: whoever can change such a folder could point
        // the link elsewhere.
        let mut folders = vec![real.parent().unwrap_or(&real).to_owned()];
        let mut on_the_way = PathBuf::new();
        for c in dir.components() {
            on_the_way.push(c);
            if on_the_way
                .symlink_metadata()
                .is_ok_and(|m| m.file_type().is_symlink())
            {
                let holder = on_the_way.parent().filter(|p| !p.as_os_str().is_empty());
                folders.push(holder.unwrap_or(Path::new(".")).to_owned());
            }
        }
        for f in folders {
            let f = f
                .canonicalize()
                .map_err(|e| format!("{}: {e}", f.display()))?;
            for d in f.ancestors() {
                let meta = std::fs::metadata(d).map_err(|e| format!("{}: {e}", d.display()))?;
                folder_safe(d, &meta, &above, uid)?;
            }
        }
        // Each plugin's folder and the files in it: the scan reads no link.
        let entries = |d: &Path| {
            std::fs::read_dir(d)
                .and_then(|r| r.collect::<std::io::Result<Vec<_>>>())
                .map_err(|e| format!("{}: {e}", d.display()))
        };
        for e in entries(&real)? {
            let meta = e
                .path()
                .symlink_metadata()
                .map_err(|err| format!("{}: {err}", e.path().display()))?;
            if !meta.is_dir() {
                continue;
            }
            private(
                &meta,
                &format!("{} (a plugin's folder)", e.path().display()),
                uid,
            )?;
            for f in entries(&e.path())? {
                let meta = f
                    .path()
                    .symlink_metadata()
                    .map_err(|err| format!("{}: {err}", f.path().display()))?;
                if meta.is_file() {
                    private(
                        &meta,
                        &format!("{} (a plugin's file)", f.path().display()),
                        uid,
                    )?;
                }
            }
        }
        Ok(real)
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
        fn a_secret_file_others_can_read_is_refused() {
            let (_d, f) = private_file();
            open_secret_as(&f, me()).expect("private");
            fs::set_permissions(&f, fs::Permissions::from_mode(0o640)).expect("chmod");
            let e = open_secret_as(&f, me()).expect_err("group reads");
            assert!(e.contains("others can read it"), "{e}");
            let e = open_secret_as(&f, me() + 1).expect_err("not mine");
            assert!(e.contains("not you"), "{e}");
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
        fn a_folder_of_plugins_must_be_private_and_so_must_those_above_and_in_it() {
            let (d, _f) = private_file();
            let mode = |p: &Path, m: u32| {
                fs::set_permissions(p, fs::Permissions::from_mode(m)).expect("chmod");
            };
            let plugins = d.path().join("plugins");
            let one = plugins.join("one");
            fs::create_dir_all(&one).expect("mkdir");
            mode(&plugins, 0o700);
            mode(&one, 0o700);
            let file = one.join("one.lysplugin");
            fs::write(&file, "m").expect("write");
            mode(&file, 0o600);
            fs::write(plugins.join("stray"), "x").expect("write");
            std::os::unix::fs::symlink(&file, one.join("link")).expect("link");
            assert_eq!(
                plugin_dir_checked(&plugins).expect("private"),
                plugins.canonicalize().expect("real")
            );
            mode(&plugins, 0o1777);
            let e = plugin_dir_checked(&plugins).expect_err("open");
            assert!(
                e.contains("others can write") && e.contains("(the plugin folder)"),
                "{e}"
            );
            mode(&plugins, 0o700);
            mode(&one, 0o770);
            let e = plugin_dir_checked(&plugins).expect_err("a plugin's folder");
            assert!(e.contains("a plugin's folder"), "{e}");
            mode(&one, 0o700);
            mode(&file, 0o666);
            let e = plugin_dir_checked(&plugins).expect_err("a plugin's file");
            assert!(e.contains("a plugin's file"), "{e}");
            mode(&file, 0o600);
            mode(d.path(), 0o777);
            let e = plugin_dir_checked(&plugins).expect_err("above");
            assert!(e.contains("a folder above the plugin folder"), "{e}");
            mode(d.path(), 0o700);
            // A link to it from a folder others can write to is refused there.
            let open = tempfile::tempdir().expect("open");
            mode(open.path(), 0o777);
            let link = open.path().join("plugins");
            std::os::unix::fs::symlink(&plugins, &link).expect("link");
            let e = plugin_dir_checked(&link).expect_err("the link's folder");
            assert!(e.contains("a folder above"), "{e}");
            // So is one that a link in the middle of the path passes through.
            let mid = open.path().join("mid");
            std::os::unix::fs::symlink(d.path(), &mid).expect("link");
            let e = plugin_dir_checked(&mid.join("plugins")).expect_err("a link on the way");
            assert!(e.contains("a folder above"), "{e}");
            // A link from a private folder is fine, and a relative path too.
            let private_dir = tempfile::tempdir().expect("private");
            mode(private_dir.path(), 0o700);
            let ok = private_dir.path().join("plugins");
            std::os::unix::fs::symlink(&plugins, &ok).expect("link");
            plugin_dir_checked(&ok).expect("a link from a private folder");
            if me() != 0 {
                let e = plugin_dir_checked_as(&plugins, me() + 1).expect_err("not mine");
                assert!(e.contains("not you"), "{e}");
            }
            let e = plugin_dir_checked(&file).expect_err("a file");
            assert!(e.contains("isn't a folder"), "{e}");
            let e = plugin_dir_checked(&d.path().join("none")).expect_err("gone");
            assert!(e.contains("none"), "{e}");
        }

        #[test]
        fn a_file_the_config_names_is_checked_and_capped() {
            let (d, f) = private_file();
            assert_eq!(
                super::super::read_private(&f, 64).expect("read"),
                b"jobs: 1\n"
            );
            let e = super::super::read_private(&f, 2).expect_err("cap");
            assert!(e.contains("more than 2"), "{e}");
            fs::set_permissions(&f, fs::Permissions::from_mode(0o666)).expect("chmod");
            let e = super::super::read_private(&f, 64).expect_err("open");
            assert!(e.contains("others can write"), "{e}");
            let e = super::super::read_private(&d.path().join("none"), 64).expect_err("gone");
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

    pub fn plugin_dir_checked(dir: &Path) -> Result<std::path::PathBuf, String> {
        let real = dir
            .canonicalize()
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        if !real.is_dir() {
            return Err(format!("{}: it isn't a folder", dir.display()));
        }
        lysis_winacl::check_named_folder(&real, "the plugin folder")?;
        let entries = |d: &Path| {
            std::fs::read_dir(d)
                .and_then(|r| r.collect::<std::io::Result<Vec<_>>>())
                .map_err(|e| format!("{}: {e}", d.display()))
        };
        for e in entries(&real)? {
            let meta = e
                .path()
                .symlink_metadata()
                .map_err(|err| format!("{}: {err}", e.path().display()))?;
            if !meta.is_dir() {
                continue;
            }
            lysis_winacl::check_named_folder(&e.path(), "a plugin's folder")?;
            for f in entries(&e.path())? {
                let path = f.path();
                let is_file = path.symlink_metadata().is_ok_and(|m| m.is_file());
                if is_file {
                    let file =
                        File::open(&path).map_err(|err| format!("{}: {err}", path.display()))?;
                    lysis_winacl::check_file(&file, &path)?;
                }
            }
        }
        Ok(real)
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

    pub fn open_secret(path: &Path) -> Result<File, String> {
        let file = open_checked(path, true)?.expect("a named file is found or refused");
        lysis_winacl::check_secret_file(&file, path)?;
        Ok(file)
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
