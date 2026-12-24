//! Files on disk: finding the files under the paths given to `create`, and
//! extracting an archive's files into a folder.
//!
//! Extract writes each file to a temp file beside its destination and
//! moves it into place only once the whole file has been checked, so a
//! damaged archive never leaves a partly written file where the real one
//! goes. It never follows a symbolic link it finds on the way down, and
//! never replaces an existing file unless told to.

use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use crate::archive::{ArchiveReader, FileMeta};
use crate::container::check_path;
use crate::error::{Error, Result};
use crate::format::FileEntry;

/// A file to add: its path in the archive, where it is on disk, and what
/// is recorded about it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceFile {
    /// The path in the archive.
    pub archive_path: String,
    /// The path on disk.
    pub path: PathBuf,
    /// Modification time and permission bits.
    pub meta: FileMeta,
}

/// What [`collect`] found.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Collected {
    /// Regular files, sorted by archive path.
    pub files: Vec<SourceFile>,
    /// Paths that can't go in an archive yet, with the reason.
    pub skipped: Vec<(PathBuf, String)>,
}

/// The archive path for a path given on the command line: relative, with
/// no `..`, its components joined with `/`.
///
/// # Errors
/// `Usage` for an absolute path, one with `..`, or one that isn't UTF-8.
pub fn archive_path_of(path: &Path) -> Result<String> {
    let mut parts = Vec::new();
    for c in path.components() {
        match c {
            Component::Normal(n) => parts.push(n.to_str().ok_or_else(|| {
                Error::Usage(format!("{}: the name isn't valid UTF-8", path.display()))
            })?),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(Error::Usage(format!(
                    "{}: paths to archive must be relative and stay inside the current folder",
                    path.display()
                )));
            }
        }
    }
    Ok(parts.join("/"))
}

/// Every regular file under `roots`, which must be relative paths inside
/// the current folder. Folders are walked in name order; symbolic links,
/// devices and other special files are skipped and listed, and so are
/// names the format refuses (see [`check_path`]). A file named twice is
/// kept once.
///
/// # Errors
/// `Usage` for a root that is absolute, has `..`, or doesn't exist, and
/// `Io` when a folder can't be read.
pub fn collect(roots: &[PathBuf]) -> Result<Collected> {
    collect_in(Path::new(""), roots)
}

/// [`collect`], with `roots` relative to `base` instead of the current
/// folder. The archive paths don't include `base`.
///
/// # Errors
/// As for [`collect`].
pub fn collect_in(base: &Path, roots: &[PathBuf]) -> Result<Collected> {
    let mut found = Collected::default();
    for root in roots {
        let name = archive_path_of(root)?;
        let on_disk = base.join(root);
        let meta = fs::symlink_metadata(&on_disk)
            .map_err(|e| Error::Usage(format!("{}: {e}", root.display())))?;
        walk(&on_disk, name, &meta, &mut found)?;
    }
    found
        .files
        .sort_by(|a, b| a.archive_path.cmp(&b.archive_path));
    found
        .files
        .dedup_by(|a, b| a.archive_path == b.archive_path);
    Ok(found)
}

fn walk(path: &Path, name: String, meta: &fs::Metadata, found: &mut Collected) -> Result<()> {
    let kind = meta.file_type();
    if kind.is_dir() {
        let mut children: Vec<_> = fs::read_dir(path)?.collect::<std::io::Result<_>>()?;
        children.sort_by_key(fs::DirEntry::file_name);
        for child in children {
            let child_path = child.path();
            let Some(child_name) = child.file_name().to_str().map(str::to_owned) else {
                found
                    .skipped
                    .push((child_path, "the name isn't valid UTF-8".into()));
                continue;
            };
            let full = if name.is_empty() {
                child_name
            } else {
                format!("{name}/{child_name}")
            };
            let child_meta = fs::symlink_metadata(&child_path)?;
            walk(&child_path, full, &child_meta, found)?;
        }
        return Ok(());
    }
    if !kind.is_file() {
        let why = if kind.is_symlink() {
            "symbolic links aren't archived yet"
        } else {
            "only regular files and folders are archived"
        };
        found.skipped.push((path.to_owned(), why.into()));
        return Ok(());
    }
    if let Err(e) = check_path(&name) {
        found.skipped.push((path.to_owned(), e.to_string()));
        return Ok(());
    }
    found.files.push(SourceFile {
        archive_path: name,
        path: path.to_owned(),
        meta: FileMeta {
            modified: meta.modified().ok(),
            mode: mode_of(meta),
        },
    });
    Ok(())
}

#[cfg(unix)]
fn mode_of(meta: &fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(meta.permissions().mode() & 0o7777)
}

#[cfg(not(unix))]
fn mode_of(_meta: &fs::Metadata) -> Option<u32> {
    None
}

/// What to extract and how.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ExtractOptions {
    /// Archive paths to extract: a file, or a folder and everything under
    /// it. Empty means every file.
    pub paths: Vec<String>,
    /// Replace files that already exist.
    pub overwrite: bool,
}

/// What [`ArchiveReader::extract_to`] did.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ExtractReport {
    /// Files written.
    pub files: usize,
    /// Bytes written.
    pub bytes: u64,
}

/// What extracting needs from a reader, as a trait object so the logic is
/// compiled once for every kind of source.
trait Extract {
    fn entries(&self) -> &[FileEntry];
    fn extract(&mut self, path: &str, out: &mut dyn Write) -> Result<u64>;
}

impl<R: std::io::Read + std::io::Seek> Extract for ArchiveReader<R> {
    fn entries(&self) -> &[FileEntry] {
        Self::entries(self)
    }
    fn extract(&mut self, path: &str, out: &mut dyn Write) -> Result<u64> {
        Self::extract(self, path, out)
    }
}

impl<R: std::io::Read + std::io::Seek> ArchiveReader<R> {
    /// Extract files into `dir`, which is created if needed.
    ///
    /// Every destination is checked before anything is written: none may
    /// exist (unless `opts.overwrite`), and no folder on the way may be a
    /// symbolic link or a file. Each file then goes to a temp file in its
    /// folder and is moved into place once it has been checked, with its
    /// modification time, and its permission bits without setuid, setgid
    /// or sticky.
    ///
    /// # Errors
    /// `Usage` when a requested path isn't in the archive or a destination
    /// is in the way, the reader's errors for a damaged archive, and `Io`.
    pub fn extract_to(&mut self, dir: &Path, opts: &ExtractOptions) -> Result<ExtractReport> {
        extract_to(self, dir, opts)
    }
}

fn selected<'a>(entries: &'a [FileEntry], paths: &[String]) -> Result<Vec<&'a FileEntry>> {
    let wanted: Vec<&str> = paths.iter().map(|p| p.trim_end_matches('/')).collect();
    for w in &wanted {
        if !entries.iter().any(|e| under(&e.path, w)) {
            return Err(Error::Usage(format!("{w:?} isn't in the archive")));
        }
    }
    Ok(entries
        .iter()
        .filter(|e| wanted.is_empty() || wanted.iter().any(|w| under(&e.path, w)))
        .collect())
}

fn under(path: &str, wanted: &str) -> bool {
    path == wanted
        || path
            .strip_prefix(wanted)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Names Windows can't create, or would read as a device.
fn windows_refuses(component: &str) -> bool {
    const DEVICES: [&str; 22] = [
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    let stem = component.split('.').next().unwrap_or(component).trim_end();
    component.ends_with(['.', ' '])
        || component.contains(['<', '>', '"', '|', '?', '*'])
        || DEVICES.iter().any(|d| d.eq_ignore_ascii_case(stem))
}

fn destination(dir: &Path, path: &str, overwrite: bool, windows: bool) -> Result<PathBuf> {
    let parts: Vec<&str> = path.split('/').collect();
    if windows && parts.iter().any(|c| windows_refuses(c)) {
        return Err(Error::Usage(format!(
            "{path:?} can't be extracted here: Windows doesn't allow that name"
        )));
    }
    let mut at = dir.to_owned();
    for (i, part) in parts.iter().enumerate() {
        at.push(part);
        let last = i + 1 == parts.len();
        let Ok(meta) = fs::symlink_metadata(&at) else {
            continue;
        };
        let in_the_way = if meta.file_type().is_symlink() && !last {
            Some("is a symbolic link; lysis doesn't extract through one")
        } else if !last && !meta.is_dir() {
            Some("is a file, but the archive has files under it")
        } else if last && meta.is_dir() {
            Some("is a folder")
        } else if last && !overwrite {
            Some("already exists (--overwrite replaces it)")
        } else {
            None
        };
        if let Some(why) = in_the_way {
            return Err(Error::Usage(format!("{} {why}", at.display())));
        }
    }
    Ok(at)
}

fn extract_to(
    reader: &mut dyn Extract,
    dir: &Path,
    opts: &ExtractOptions,
) -> Result<ExtractReport> {
    let entries: Vec<FileEntry> = selected(reader.entries(), &opts.paths)?
        .into_iter()
        .cloned()
        .collect();
    let targets = entries
        .iter()
        .map(|e| destination(dir, &e.path, opts.overwrite, cfg!(windows)))
        .collect::<Result<Vec<_>>>()?;
    let mut report = ExtractReport::default();
    for (entry, target) in entries.iter().zip(&targets) {
        let parent = target.parent().unwrap_or(dir);
        fs::create_dir_all(parent)?;
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        report.bytes += reader.extract(&entry.path, tmp.as_file_mut())?;
        if let Some(t) = entry.modified {
            tmp.as_file().set_modified(t.to_system_time())?;
        }
        set_mode(tmp.as_file(), entry.mode)?;
        let placed = if opts.overwrite {
            tmp.persist(target).map(drop)
        } else {
            tmp.persist_noclobber(target).map(drop)
        };
        placed.map_err(|e| Error::Io(e.error))?;
        report.files += 1;
    }
    Ok(report)
}

#[cfg(unix)]
fn set_mode(file: &fs::File, mode: Option<u32>) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(m) = mode {
        file.set_permissions(fs::Permissions::from_mode(m & 0o777))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn set_mode(_file: &fs::File, _mode: Option<u32>) -> Result<()> {
    Ok(())
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::io::Cursor;
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;
    use crate::archive::{ArchiveWriter, Options};
    use crate::codec::CodecSettings;
    use crate::format::Codec;
    use crate::limits::ReaderLimits;

    fn fast() -> Options {
        Options {
            exclude_codecs: vec![Codec::Xz],
            codec_settings: CodecSettings {
                zstd_level: 1,
                zstd_ultra_level: 1,
                ..CodecSettings::default()
            },
            jobs: 1,
            ..Options::default()
        }
    }

    fn tree() -> tempfile::TempDir {
        let d = tempfile::tempdir().expect("dir");
        fs::create_dir_all(d.path().join("in/sub")).expect("mkdir");
        fs::write(d.path().join("in/a.txt"), b"alpha alpha alpha").expect("a");
        fs::write(d.path().join("in/sub/b.bin"), [7u8; 100]).expect("b");
        d
    }

    fn archive(files: &[(&str, &[u8], FileMeta)]) -> Vec<u8> {
        let mut w = ArchiveWriter::create(Cursor::new(Vec::new()), fast()).expect("create");
        for (p, d, m) in files {
            w.add_reader(p, &mut &d[..], *m).expect("add");
        }
        w.finish().expect("finish").0.into_inner()
    }

    fn reader(bytes: Vec<u8>) -> ArchiveReader<Cursor<Vec<u8>>> {
        ArchiveReader::open(Cursor::new(bytes), ReaderLimits::default()).expect("open")
    }

    #[test]
    fn archive_paths_are_relative_and_slash_separated() {
        assert_eq!(archive_path_of(Path::new("./in/a")).expect("ok"), "in/a");
        assert_eq!(archive_path_of(Path::new(".")).expect("ok"), "");
        for bad in ["../x", "in/../../x"] {
            let e = archive_path_of(Path::new(bad)).expect_err("refused");
            assert!(e.to_string().contains("relative"), "{e}");
        }
        let abs = std::env::temp_dir();
        assert!(archive_path_of(&abs).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_root_that_isnt_utf8_is_refused() {
        use std::os::unix::ffi::OsStrExt;
        let p = Path::new(std::ffi::OsStr::from_bytes(b"in/\xff"));
        let e = archive_path_of(p).expect_err("refused");
        assert!(e.to_string().contains("UTF-8"), "{e}");
    }

    #[test]
    fn collect_finds_regular_files_in_name_order() {
        let d = tree();
        let found = collect_in(
            d.path(),
            &[PathBuf::from("in"), PathBuf::from("./in/a.txt")],
        )
        .expect("collect");
        let names: Vec<_> = found
            .files
            .iter()
            .map(|f| f.archive_path.as_str())
            .collect();
        assert_eq!(names, ["in/a.txt", "in/sub/b.bin"]);
        assert!(found.skipped.is_empty());
        assert!(found.files[0].meta.modified.is_some());
        assert_eq!(found.files[0].meta.mode.is_some(), cfg!(unix));
        let all = collect_in(&d.path().join("in"), &[PathBuf::from(".")]).expect("dot");
        let names: Vec<_> = all.files.iter().map(|f| f.archive_path.as_str()).collect();
        assert_eq!(names, ["a.txt", "sub/b.bin"]);
        let e = collect_in(d.path(), &[PathBuf::from("missing")]).expect_err("missing");
        assert!(e.to_string().contains("missing"), "{e}");
    }

    #[test]
    fn names_the_format_refuses_are_skipped() {
        let d = tree();
        fs::write(d.path().join("in/e\u{301}.txt"), b"nfd").expect("nfd");
        let found = collect_in(d.path(), &[PathBuf::from("in")]).expect("collect");
        assert_eq!(found.files.len(), 2);
        assert_eq!(found.skipped.len(), 1);
        assert!(found.skipped[0].1.contains("NFC"), "{:?}", found.skipped);
    }

    #[cfg(unix)]
    #[test]
    fn links_sockets_and_odd_names_are_skipped() {
        use std::os::unix::ffi::OsStrExt;
        let d = tree();
        std::os::unix::fs::symlink("a.txt", d.path().join("in/link")).expect("link");
        let _sock = std::os::unix::net::UnixListener::bind(d.path().join("in/sock")).expect("sock");
        fs::write(
            d.path()
                .join("in")
                .join(std::ffi::OsStr::from_bytes(b"bad\xff")),
            b"x",
        )
        .expect("odd name");
        let found = collect_in(d.path(), &[PathBuf::from("in")]).expect("collect");
        assert_eq!(found.files.len(), 2);
        let why: Vec<_> = found.skipped.iter().map(|s| s.1.as_str()).collect();
        assert_eq!(why.len(), 3, "{why:?}");
        assert!(why.iter().any(|w| w.contains("symbolic")));
        assert!(why.iter().any(|w| w.contains("regular")));
        assert!(why.iter().any(|w| w.contains("UTF-8")));
    }

    #[test]
    fn extract_writes_every_file_with_its_time_and_mode() {
        let when = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let bytes = archive(&[
            (
                "in/a.txt",
                b"alpha",
                FileMeta {
                    modified: Some(when),
                    mode: Some(0o4751),
                },
            ),
            ("in/sub/b.bin", b"beta", FileMeta::default()),
        ]);
        let out = tempfile::tempdir().expect("out");
        let dest = out.path().join("new");
        let report = reader(bytes.clone())
            .extract_to(&dest, &ExtractOptions::default())
            .expect("extract");
        assert_eq!(report, ExtractReport { files: 2, bytes: 9 });
        let a = dest.join("in/a.txt");
        assert_eq!(fs::read(&a).expect("a"), b"alpha");
        assert_eq!(fs::read(dest.join("in/sub/b.bin")).expect("b"), b"beta");
        assert_eq!(fs::metadata(&a).expect("meta").modified().expect("t"), when);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&a).expect("meta").permissions().mode() & 0o7777;
            assert_eq!(mode, 0o751, "setuid is dropped");
        }
        let left: Vec<_> = fs::read_dir(dest.join("in"))
            .expect("ls")
            .map(|e| e.expect("e").file_name())
            .collect();
        assert_eq!(left.len(), 2, "no temp files left: {left:?}");
    }

    #[test]
    fn extract_takes_only_the_paths_asked_for() {
        let bytes = archive(&[
            ("in/a.txt", b"alpha", FileMeta::default()),
            ("in/sub/b.bin", b"beta", FileMeta::default()),
            ("in/subway", b"gamma", FileMeta::default()),
        ]);
        let out = tempfile::tempdir().expect("out");
        let opts = ExtractOptions {
            paths: vec!["in/sub/".into()],
            overwrite: false,
        };
        let r = reader(bytes.clone())
            .extract_to(out.path(), &opts)
            .expect("extract");
        assert_eq!(r.files, 1);
        assert!(out.path().join("in/sub/b.bin").exists());
        assert!(!out.path().join("in/subway").exists());
        assert!(!out.path().join("in/a.txt").exists());
        let opts = ExtractOptions {
            paths: vec!["in/su".into()],
            overwrite: false,
        };
        let e = reader(bytes)
            .extract_to(out.path(), &opts)
            .expect_err("not there");
        assert!(e.to_string().contains("isn't in the archive"), "{e}");
    }

    #[test]
    fn extract_replaces_a_file_only_when_told_to() {
        let bytes = archive(&[("a.txt", b"new", FileMeta::default())]);
        let out = tempfile::tempdir().expect("out");
        fs::write(out.path().join("a.txt"), b"old").expect("old");
        let e = reader(bytes.clone())
            .extract_to(out.path(), &ExtractOptions::default())
            .expect_err("exists");
        assert!(e.to_string().contains("already exists"), "{e}");
        assert_eq!(fs::read(out.path().join("a.txt")).expect("a"), b"old");
        let opts = ExtractOptions {
            paths: Vec::new(),
            overwrite: true,
        };
        reader(bytes)
            .extract_to(out.path(), &opts)
            .expect("overwrite");
        assert_eq!(fs::read(out.path().join("a.txt")).expect("a"), b"new");
    }

    #[test]
    fn nothing_is_written_when_a_destination_is_in_the_way() {
        let bytes = archive(&[
            ("a.txt", b"first", FileMeta::default()),
            ("in/b", b"second", FileMeta::default()),
        ]);
        let out = tempfile::tempdir().expect("out");
        fs::write(out.path().join("in"), b"a file").expect("file");
        let opts = ExtractOptions {
            paths: Vec::new(),
            overwrite: true,
        };
        let e = reader(bytes.clone())
            .extract_to(out.path(), &opts)
            .expect_err("in the way");
        assert!(e.to_string().contains("has files under it"), "{e}");
        assert!(!out.path().join("a.txt").exists(), "checked before writing");
        fs::remove_file(out.path().join("in")).expect("rm");
        fs::create_dir_all(out.path().join("in/b")).expect("dir");
        let e = reader(bytes)
            .extract_to(out.path(), &opts)
            .expect_err("folder");
        assert!(e.to_string().contains("is a folder"), "{e}");
    }

    #[cfg(unix)]
    #[test]
    fn extract_never_goes_through_a_symbolic_link() {
        let bytes = archive(&[("in/b", b"second", FileMeta::default())]);
        let out = tempfile::tempdir().expect("out");
        let elsewhere = tempfile::tempdir().expect("elsewhere");
        std::os::unix::fs::symlink(elsewhere.path(), out.path().join("in")).expect("link");
        let opts = ExtractOptions {
            paths: Vec::new(),
            overwrite: true,
        };
        let e = reader(bytes)
            .extract_to(out.path(), &opts)
            .expect_err("link");
        assert!(e.to_string().contains("symbolic link"), "{e}");
        assert!(!elsewhere.path().join("b").exists());
    }

    #[test]
    fn a_damaged_file_leaves_nothing_behind() {
        let data = vec![9u8; 5000];
        let mut bytes = archive(&[("a.bin", &data, FileMeta::default())]);
        let mut c =
            crate::container::ContainerReader::open(Cursor::new(bytes.clone())).expect("open");
        let key = c.manifest().blobs[0].key.clone();
        let at = usize::try_from(c.blob_info(&key).expect("info").payload_offset).expect("small");
        bytes[at] ^= 0x55;
        let out = tempfile::tempdir().expect("out");
        assert!(
            reader(bytes)
                .extract_to(out.path(), &ExtractOptions::default())
                .is_err()
        );
        assert_eq!(fs::read_dir(out.path()).expect("ls").count(), 0);
    }

    #[test]
    fn windows_names_are_checked_where_windows_needs_it() {
        for bad in [
            "CON",
            "con.txt",
            "Lpt1",
            "a?b",
            "trailing.",
            "space ",
            "nul .x",
        ] {
            assert!(windows_refuses(bad), "{bad}");
        }
        for ok in ["console", "a.txt", "COM10", "x y"] {
            assert!(!windows_refuses(ok), "{ok}");
        }
        let d = tempfile::tempdir().expect("d");
        let e = destination(d.path(), "in/aux.c", false, true).expect_err("refused");
        assert!(e.to_string().contains("Windows"), "{e}");
        destination(d.path(), "in/aux.c", false, false).expect("fine elsewhere");
    }
}
