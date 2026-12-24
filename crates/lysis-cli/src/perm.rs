//! The config file must not be writable by anyone but the current user,
//! because it can name recipients and trusted signers ("Configurable
//! values" in `docs/design.md`). On Unix the file and its folder must be
//! owned by the current user with no group or other write permission, as
//! ssh checks `~/.ssh`. On Windows the file's access list may grant write
//! access only to the current user, SYSTEM and Administrators.

use std::path::Path;

/// Check the config file at `path`.
///
/// # Errors
/// A message naming the file or folder and what to change.
pub fn check_config_file(path: &Path) -> Result<(), String> {
    imp::check(path)
}

#[cfg(unix)]
mod imp {
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    pub fn check(path: &Path) -> Result<(), String> {
        check_as(path, rustix::process::geteuid().as_raw())
    }

    /// [`check`] for the user `uid`, so a test can be someone else.
    pub fn check_as(path: &Path, uid: u32) -> Result<(), String> {
        let real = path
            .canonicalize()
            .map_err(|e| format!("{}: {e}", path.display()))?;
        owned_and_private(&real, path, uid, "")?;
        if let Some(dir) = real.parent() {
            let what = format!(" (the folder the config file {} is in)", path.display());
            owned_and_private(dir, dir, uid, &what)?;
        }
        Ok(())
    }

    fn owned_and_private(real: &Path, shown: &Path, uid: u32, what: &str) -> Result<(), String> {
        let meta = std::fs::metadata(real).map_err(|e| format!("{}: {e}", shown.display()))?;
        let shown = shown.display();
        if meta.uid() != uid {
            return Err(format!(
                "{shown}{what}: it belongs to user {}, not you (user {uid}); lysis only reads a config file you own",
                meta.uid()
            ));
        }
        if meta.mode() & 0o022 != 0 {
            return Err(format!(
                "{shown}{what}: others can write to it; run chmod go-w {shown}"
            ));
        }
        Ok(())
    }

    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    mod tests {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        use super::*;

        fn private_file() -> (tempfile::TempDir, std::path::PathBuf) {
            let d = tempfile::tempdir().expect("dir");
            fs::set_permissions(d.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
            let f = d.path().join("config.yml");
            fs::write(&f, "jobs: 1\n").expect("write");
            fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).expect("chmod");
            (d, f)
        }

        #[test]
        fn a_private_file_passes() {
            let (_d, f) = private_file();
            check(&f).expect("private");
        }

        #[test]
        fn group_or_other_write_is_refused_for_the_file_and_its_folder() {
            let (d, f) = private_file();
            fs::set_permissions(&f, fs::Permissions::from_mode(0o620)).expect("chmod");
            let e = check(&f).expect_err("group write");
            assert!(
                e.contains("others can write") && e.contains("chmod go-w"),
                "{e}"
            );
            fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).expect("chmod");
            fs::set_permissions(d.path(), fs::Permissions::from_mode(0o777)).expect("chmod");
            let e = check(&f).expect_err("folder");
            assert!(e.contains("the folder"), "{e}");
        }

        #[test]
        fn a_file_of_another_user_is_refused() {
            let (_d, f) = private_file();
            let me = rustix::process::geteuid().as_raw();
            let e = check_as(&f, me.wrapping_add(1)).expect_err("not mine");
            assert!(e.contains("belongs to user"), "{e}");
        }

        #[test]
        fn a_missing_file_is_named() {
            let e = check(Path::new("/nonexistent/lysis.yml")).expect_err("missing");
            assert!(e.contains("lysis.yml"), "{e}");
        }
    }
}

#[cfg(windows)]
mod imp {
    pub use lysis_winacl::check;
}
