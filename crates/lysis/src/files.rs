//! Files on disk: finding the files under the paths given to `create`, and
//! extracting an archive's files into a folder.
//!
//! Extract writes each file to a temp file beside its destination and
//! moves it into place only once the whole file has been checked, so a
//! damaged archive never leaves a partly written file where the real one
//! goes. It never follows a symbolic link it finds on the way down, and
//! never replaces an existing file unless told to.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use crate::archive::{ArchiveReader, FileMeta};
use crate::container::check_path;
use crate::error::{Error, Result};
use crate::format::{FileEntry, FolderEntry, LinkEntry, Principal};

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

/// An empty folder to add: its path in the archive and what is recorded
/// about it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceFolder {
    /// The path in the archive.
    pub archive_path: String,
    /// The path on disk.
    pub path: PathBuf,
    /// Modification time and permission bits.
    pub meta: FileMeta,
}

/// A symbolic link found: its path in the archive, where it is on disk,
/// and its target as the link holds it, with `/` between components.
/// Whether it may go in an archive is the writer's to say.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceLink {
    /// The path in the archive.
    pub archive_path: String,
    /// The path on disk.
    pub path: PathBuf,
    /// The target text.
    pub target: String,
    /// Modification time of the link itself.
    pub meta: FileMeta,
    /// What is recorded about the folder it was found in, when that folder
    /// was walked: kept as an empty folder if the link is left out and
    /// nothing else is in it. `None` for a link given as a root.
    pub folder: Option<FileMeta>,
}

/// What [`collect`] found.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Collected {
    /// Regular files, sorted by archive path.
    pub files: Vec<SourceFile>,
    /// Every folder walked but an unnamed root (`.`), empty or not, sorted
    /// by archive path.
    pub folders: Vec<SourceFolder>,
    /// Symbolic links, sorted by archive path, never followed.
    pub links: Vec<SourceLink>,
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
/// the current folder, and every folder with nothing collected under it.
/// Folders are walked in name order; symbolic links, devices and other
/// special files are skipped and listed, and so are names the format
/// refuses (see [`check_path`]). A file or folder named twice is kept
/// once.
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
    let mut links = BTreeMap::new();
    for root in roots {
        let name = archive_path_of(root)?;
        let on_disk = base.join(root);
        let meta = fs::symlink_metadata(&on_disk)
            .map_err(|e| Error::Usage(format!("{}: {e}", root.display())))?;
        walk(&on_disk, name, &meta, None, &mut found, &mut links)?;
    }
    found
        .files
        .sort_by(|a, b| a.archive_path.cmp(&b.archive_path));
    found
        .files
        .dedup_by(|a, b| a.archive_path == b.archive_path);
    // A file is a hard link only among the names collected.
    let mut names: BTreeMap<u64, usize> = BTreeMap::new();
    for key in found.files.iter().filter_map(|f| f.meta.hard_link) {
        *names.entry(key).or_default() += 1;
    }
    for f in &mut found.files {
        f.meta.hard_link = f.meta.hard_link.filter(|k| names[k] > 1);
    }
    found
        .folders
        .sort_by(|a, b| a.archive_path.cmp(&b.archive_path));
    found
        .folders
        .dedup_by(|a, b| a.archive_path == b.archive_path);
    found
        .links
        .sort_by(|a, b| a.archive_path.cmp(&b.archive_path));
    found
        .links
        .dedup_by(|a, b| a.archive_path == b.archive_path);
    Ok(found)
}

fn walk(
    path: &Path,
    name: String,
    meta: &fs::Metadata,
    folder: Option<FileMeta>,
    found: &mut Collected,
    links: &mut BTreeMap<(u64, u128), u64>,
) -> Result<()> {
    let kind = meta.file_type();
    if kind.is_dir() {
        let mut children: Vec<_> = fs::read_dir(path)
            .and_then(Iterator::collect::<std::io::Result<_>>)
            .map_err(|e| at(path, &e))?;
        children.sort_by_key(fs::DirEntry::file_name);
        let own = meta_at(path, meta);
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
            let child_meta = fs::symlink_metadata(&child_path).map_err(|e| at(&child_path, &e))?;
            walk(
                &child_path,
                full,
                &child_meta,
                Some(own.clone()),
                found,
                links,
            )?;
        }
        // Every folder but the unnamed root, empty or not, with its own
        // metadata.
        if !name.is_empty() {
            match check_path(&name) {
                Ok(()) => found.folders.push(SourceFolder {
                    archive_path: name,
                    path: path.to_owned(),
                    meta: own,
                }),
                Err(e) => found.skipped.push((path.to_owned(), e.to_string())),
            }
        }
        return Ok(());
    }
    if kind.is_symlink() {
        if let Err(e) = check_path(&name) {
            found.skipped.push((path.to_owned(), e.to_string()));
            return Ok(());
        }
        let target = fs::read_link(path).map_err(|e| at(path, &e))?;
        match link_text(&target) {
            Some(target) => found.links.push(SourceLink {
                archive_path: name,
                path: path.to_owned(),
                target,
                meta: meta_at(path, meta),
                folder,
            }),
            None => found.skipped.push((
                path.to_owned(),
                "the link's target isn't valid UTF-8".into(),
            )),
        }
        return Ok(());
    }
    if !kind.is_file() {
        found.skipped.push((
            path.to_owned(),
            "only regular files, folders and links are archived".into(),
        ));
        return Ok(());
    }
    if let Err(e) = check_path(&name) {
        found.skipped.push((path.to_owned(), e.to_string()));
        return Ok(());
    }
    let mut file_meta = meta_at(path, meta);
    // Every name of one file on disk gets the same number.
    file_meta.hard_link = link_key(path, meta, &file_meta).map(|key| {
        let next = links.len() as u64 + 1;
        *links.entry(key).or_insert(next)
    });
    found.files.push(SourceFile {
        archive_path: name,
        path: path.to_owned(),
        meta: file_meta,
    });
    Ok(())
}

/// A link's target as text with `/` between its components, as the
/// archive keeps it, or `None` when it isn't UTF-8.
#[cfg(unix)]
fn link_text(target: &Path) -> Option<String> {
    target.to_str().map(str::to_owned)
}

/// A link's target as text with `/` between its components, as the
/// archive keeps it, or `None` when it isn't UTF-8. A drive or a root
/// stays at its start, so the target still reads as absolute.
#[cfg(not(unix))]
fn link_text(target: &Path) -> Option<String> {
    target.to_str().map(|t| t.replace('\\', "/"))
}

/// What is recorded for the file, folder or link at `path`, which `meta`
/// describes, never following a link: [`meta_of`] and its extended
/// attributes, or on Windows its security descriptor.
#[must_use]
pub fn meta_at(path: &Path, meta: &fs::Metadata) -> FileMeta {
    if meta.is_file()
        && let Some(file) = open_no_follow(path)
    {
        // The mode, owner and attributes all come from the one open file,
        // and its identity holds the content to it too.
        if let Ok(m) = file.metadata()
            && m.is_file()
        {
            return meta_of_open(&file, &m);
        }
    }
    let extras = crate::xattrs::at(path, meta.file_type().is_symlink());
    let (streams, streams_unread) = streams_at(path, meta);
    FileMeta {
        xattrs: extras.xattrs,
        win_security: extras.win_security,
        xattrs_unread: extras.xattrs_unread,
        security_unread: extras.security_unread,
        streams,
        streams_unread,
        ..meta_of(meta)
    }
}

/// The names of the alternate data streams of the file or folder at
/// `path`, which `meta` describes, and why they couldn't be listed if they
/// couldn't; a link has none.
#[cfg(windows)]
fn streams_at(path: &Path, meta: &fs::Metadata) -> (Vec<String>, Option<String>) {
    let opened = if meta.is_dir() {
        lysis_winfs::open_folder_for_streams(path)
    } else if meta.is_file() {
        lysis_winfs::open_attributes(path)
    } else {
        return (Vec::new(), None);
    };
    match opened.and_then(|f| lysis_winfs::streams_of(&f)) {
        Ok((names, 0)) => (names, None),
        Ok((names, bad)) => (
            names,
            Some(format!("{bad} whose names aren't valid UTF-16")),
        ),
        Err(e) => (Vec::new(), Some(e.to_string())),
    }
}

/// Only Windows has alternate data streams to list.
#[cfg(not(windows))]
const fn streams_at(_path: &Path, _meta: &fs::Metadata) -> (Vec<String>, Option<String>) {
    (Vec::new(), None)
}

/// The alternate data stream `name` of `base`, opened through its handle
/// to be read.
///
/// # Errors
/// The system's error; `Usage` where there are no streams to read.
#[cfg(windows)]
pub(crate) fn open_stream(base: &fs::File, name: &str) -> Result<fs::File> {
    Ok(lysis_winfs::open_stream(base, name, false)?)
}

/// Only Windows has alternate data streams to read.
///
/// # Errors
/// Always `Usage`.
#[cfg(not(windows))]
pub(crate) fn open_stream(_base: &fs::File, _name: &str) -> Result<fs::File> {
    Err(Error::Usage(
        "alternate data streams can be read only on Windows".into(),
    ))
}

/// The folder at `path`, opened to read its alternate data streams.
///
/// # Errors
/// The system's error; `Usage` where there are no streams to read.
#[cfg(windows)]
pub(crate) fn open_folder_for_streams(path: &Path) -> Result<fs::File> {
    Ok(lysis_winfs::open_folder_for_streams(path)?)
}

/// Only Windows has alternate data streams to read.
///
/// # Errors
/// Always `Usage`.
#[cfg(not(windows))]
pub(crate) fn open_folder_for_streams(_path: &Path) -> Result<fs::File> {
    Err(Error::Usage(
        "alternate data streams can be read only on Windows".into(),
    ))
}

/// The regular file at `path` opened to read, never through a link and
/// never waiting on a pipe swapped in; none when it can't be.
#[cfg(unix)]
fn open_no_follow(path: &Path) -> Option<fs::File> {
    use rustix::fs::{Mode, OFlags};
    let flags =
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY;
    rustix::fs::open(path, flags, Mode::empty())
        .ok()
        .map(fs::File::from)
}

/// Windows reads a file's descriptor by path, as a reparse point.
#[cfg(not(unix))]
const fn open_no_follow(_path: &Path) -> Option<fs::File> {
    None
}

/// Which file on disk the regular file at `path` is, when it has more than
/// one name: on Unix its device and inode, read from the open file, and
/// the link count from `meta`.
#[cfg(unix)]
fn link_key(_path: &Path, meta: &fs::Metadata, read: &FileMeta) -> Option<(u64, u128)> {
    use std::os::unix::fs::MetadataExt;
    read.identity
        .filter(|_| meta.nlink() > 1)
        .map(|(dev, ino)| (dev, u128::from(ino)))
}

/// Which file on disk the regular file at `path` is, when it has more than
/// one name: its volume serial number and 128-bit file id, opened as a
/// reparse point.
#[cfg(windows)]
fn link_key(path: &Path, _meta: &fs::Metadata, _read: &FileMeta) -> Option<(u64, u128)> {
    lysis_winfs::link_id_of(path)
        .ok()
        .filter(|(_, names)| *names > 1)
        .map(|(key, _)| key)
}

/// The device and inode `meta` describes, on Unix.
#[cfg(unix)]
#[must_use]
pub fn identity_of(meta: &fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    Some((meta.dev(), meta.ino()))
}

/// Only Unix has a stable identity to check here.
#[cfg(not(unix))]
#[must_use]
pub const fn identity_of(_meta: &fs::Metadata) -> Option<(u64, u64)> {
    None
}

/// What is recorded for the open file `file`, which `meta` describes:
/// [`meta_of`] and its extended attributes, or on Windows its security
/// descriptor.
#[must_use]
pub fn meta_of_open(file: &fs::File, meta: &fs::Metadata) -> FileMeta {
    let extras = crate::xattrs::of(file);
    FileMeta {
        xattrs: extras.xattrs,
        win_security: extras.win_security,
        xattrs_unread: extras.xattrs_unread,
        security_unread: extras.security_unread,
        ..meta_of(meta)
    }
}

/// What is recorded for what `meta` describes, where the system has it:
/// its times, its mode, its owner and group with their names, and
/// Windows' attributes.
#[must_use]
pub fn meta_of(meta: &fs::Metadata) -> FileMeta {
    let (owner, group) = owners_of(meta, crate::names::Names::system());
    FileMeta {
        modified: meta.modified().ok(),
        mode: mode_of(meta),
        accessed: meta.accessed().ok(),
        created: meta.created().ok(),
        changed: changed_of(meta),
        owner,
        group,
        win_attributes: win_attributes_of(meta),
        xattrs: Vec::new(),
        win_security: None,
        xattrs_unread: None,
        security_unread: None,
        identity: identity_of(meta),
        hard_link: None,
        streams: Vec::new(),
        streams_unread: None,
    }
}

/// The owner and group of what `meta` describes, with the names `names`
/// gives them.
#[cfg(unix)]
fn owners_of(
    meta: &fs::Metadata,
    names: &crate::names::Names,
) -> (Option<Principal>, Option<Principal>) {
    use std::os::unix::fs::MetadataExt;
    let principal = |id: u32, name: Option<&str>| Principal {
        id: Some(u64::from(id)),
        name: name.map(str::to_owned),
    };
    (
        Some(principal(meta.uid(), names.user_name(meta.uid()))),
        Some(principal(meta.gid(), names.group_name(meta.gid()))),
    )
}

/// Windows keeps the owner in the security descriptor (step 9f).
#[cfg(not(unix))]
const fn owners_of(
    _meta: &fs::Metadata,
    _names: &crate::names::Names,
) -> (Option<Principal>, Option<Principal>) {
    (None, None)
}

/// The last status change time.
#[cfg(unix)]
fn changed_of(meta: &fs::Metadata) -> Option<std::time::SystemTime> {
    use std::os::unix::fs::MetadataExt;
    let secs = u64::try_from(meta.ctime()).ok()?;
    let nanos = u32::try_from(meta.ctime_nsec()).ok()?;
    Some(std::time::UNIX_EPOCH + std::time::Duration::new(secs, nanos))
}

/// The standard library gives no change time here.
#[cfg(not(unix))]
const fn changed_of(_meta: &fs::Metadata) -> Option<std::time::SystemTime> {
    None
}

/// Windows' attributes that a program can set: read-only, hidden, system
/// and archive.
pub const WIN_ATTRIBUTES: u32 = 0x1 | 0x2 | 0x4 | 0x20;

#[cfg(windows)]
fn win_attributes_of(meta: &fs::Metadata) -> Option<u32> {
    use std::os::windows::fs::MetadataExt;
    Some(meta.file_attributes() & WIN_ATTRIBUTES)
}

#[cfg(not(windows))]
const fn win_attributes_of(_meta: &fs::Metadata) -> Option<u32> {
    None
}

/// An I/O error that names the path.
fn at(path: &Path, e: &std::io::Error) -> Error {
    Error::Io(std::io::Error::new(
        e.kind(),
        format!("{}: {e}", path.display()),
    ))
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
    /// Extract each `(OLD, NEW)`'s file, or folder and everything under it,
    /// under `NEW` instead, without changing the archive. `NEW` goes
    /// through every destination check.
    pub renames: Vec<(String, String)>,
    /// Make no symbolic links.
    pub skip_links: bool,
    /// What is set back from what the archive recorded.
    pub restore: crate::restore::Restore,
    /// Make a file's later names as copies rather than hard links to its
    /// first, as the archive records them: `--no-hard-links`.
    pub copy_hard_links: bool,
    /// The archive's own mark of the web, its `Zone.Identifier` stream,
    /// when it has one, as [`mark_of_the_web`] reads it from the archive
    /// file: every file extracted on Windows gets it, or a mark of a
    /// stricter zone the file's recorded mark names. `None` puts no mark
    /// on, so a program extracting an archive from the internet reads it
    /// there.
    pub mark_of_the_web: Option<Vec<u8>>,
    /// Put marks of the web on with no download addresses, as plain marks
    /// of their zones: `mark-addresses: drop`.
    pub drop_mark_addresses: bool,
}

/// What [`ArchiveReader::extract_to`] did.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ExtractReport {
    /// Files written.
    pub files: usize,
    /// Empty folders made or found in place.
    pub folders: usize,
    /// Symbolic links made.
    pub links: usize,
    /// Bytes written.
    pub bytes: u64,
    /// What couldn't be set back, one line for each kind, such as owner
    /// names this system doesn't know.
    pub notes: Vec<String>,
}

/// What extracting needs from a reader, as a trait object so the logic is
/// compiled once for every kind of source.
trait Extract {
    fn entries(&self) -> &[FileEntry];
    fn folders(&self) -> &[FolderEntry];
    fn links(&self) -> &[LinkEntry];
    fn max_link_hops(&self) -> u64;
    fn extract(&mut self, path: &str, out: &mut dyn Write) -> Result<u64>;
    fn extract_content(
        &mut self,
        digest: &crate::format::Digest,
        out: &mut dyn Write,
    ) -> Result<u64>;
    fn content_size(&self, digest: &crate::format::Digest) -> Option<u64>;
}

impl<R: std::io::Read + std::io::Seek> Extract for ArchiveReader<R> {
    fn entries(&self) -> &[FileEntry] {
        Self::entries(self)
    }
    fn folders(&self) -> &[FolderEntry] {
        Self::folders(self)
    }
    fn links(&self) -> &[LinkEntry] {
        Self::links(self)
    }
    fn max_link_hops(&self) -> u64 {
        self.container().max_link_hops()
    }
    fn extract(&mut self, path: &str, out: &mut dyn Write) -> Result<u64> {
        Self::extract(self, path, out)
    }
    fn extract_content(
        &mut self,
        digest: &crate::format::Digest,
        out: &mut dyn Write,
    ) -> Result<u64> {
        Self::extract_content(self, digest, out)
    }
    fn content_size(&self, digest: &crate::format::Digest) -> Option<u64> {
        Self::content_size(self, digest)
    }
}

impl<R: std::io::Read + std::io::Seek> ArchiveReader<R> {
    /// Extract files into `dir`, which is created if needed.
    ///
    /// First every destination is checked: no two may collide (a file and a
    /// folder of the same name, or, on macOS and Windows, names that differ
    /// only in case), none may exist unless `opts.overwrite`, and no folder
    /// on the way may be a symbolic link or a file. Then every file is
    /// decoded into a temp file in its folder and checked. Only when all of
    /// them are does any move into place; if one fails, the temp files and
    /// the folders this call made are removed. Each file gets back what
    /// `opts.restore` asks for: by default its times and its permission
    /// bits less the umask, with no set-id or sticky bits (see
    /// [`crate::restore::Restore`]).
    ///
    /// On Unix the folders are walked relative to open handles and never
    /// through a symbolic link, so another user who can write in `dir`
    /// can't redirect a file elsewhere while the extract runs. On Windows
    /// the walk is by path and checked again just before each move.
    ///
    /// # Errors
    /// `Usage` when a requested path isn't in the archive or a destination
    /// is in the way, the reader's errors for a damaged archive, and `Io`.
    pub fn extract_to(&mut self, dir: &Path, opts: &ExtractOptions) -> Result<ExtractReport> {
        fs::create_dir_all(dir)?;
        let mut place = imp::Place::open(dir)?;
        extract_to(self, &mut place, dir, opts)
    }
}

/// The paths `paths` asks for, trimmed of a last `/`; each must name a
/// file or empty folder of `all`, or a folder with one under it.
fn wanted<'a>(all: &[&str], paths: &'a [String]) -> Result<Vec<&'a str>> {
    let wanted: Vec<&str> = paths.iter().map(|p| p.trim_end_matches('/')).collect();
    for w in &wanted {
        if !all.iter().any(|p| under(p, w)) {
            return Err(Error::Usage(format!("{w:?} isn't in the archive")));
        }
    }
    Ok(wanted)
}

/// Check each rename: its `NEW` a valid path, its `OLD` in `all`.
fn check_renames(all: &[&str], renames: &[(String, String)]) -> Result<()> {
    for (old, new) in renames {
        crate::container::check_path(new)
            .map_err(|e| Error::Usage(format!("--as {old}={new}: {e}")))?;
        if !all.iter().any(|p| under(p, old)) {
            return Err(Error::Usage(format!("{old:?} isn't in the archive")));
        }
    }
    Ok(())
}

/// Where `path` goes: its own path, or the new one a rename gives it.
fn renamed(path: &str, renames: &[(String, String)]) -> Result<String> {
    let mut found = renames.iter().filter(|(old, _)| under(path, old));
    match (found.next(), found.next()) {
        (None, _) => Ok(path.to_owned()),
        (Some((old, new)), None) => Ok(format!("{new}{}", &path[old.len()..])),
        (Some((a, _)), Some((b, _))) => Err(Error::Usage(format!(
            "{path:?} is renamed both by --as {a} and by --as {b}"
        ))),
    }
}

fn under(path: &str, wanted: &str) -> bool {
    path == wanted
        || path
            .strip_prefix(wanted)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Refuse paths that would land on the same file: a file or link that is
/// a folder of another path (`a` and `a/b`), and with `fold_case`, names
/// that differ only in case, which macOS and Windows file systems treat as
/// one. A path in `folders` is a folder, so paths under it are fine.
pub(crate) fn collisions(paths: &[&str], folders: &[&str], fold_case: bool) -> Result<()> {
    let folders: std::collections::BTreeSet<&str> = folders.iter().copied().collect();
    let mut keys: Vec<(String, &str)> = paths
        .iter()
        .map(|p| {
            (
                if fold_case {
                    p.to_lowercase()
                } else {
                    (*p).to_owned()
                },
                *p,
            )
        })
        .collect();
    keys.sort();
    for w in keys.windows(2) {
        if w[0].0 == w[1].0 {
            return Err(Error::Usage(format!(
                "{:?} and {:?} would be the same file here",
                w[0].1, w[1].1
            )));
        }
    }
    for (key, path) in keys.iter().filter(|(_, p)| !folders.contains(p)) {
        let folder = format!("{key}/");
        let at = keys.partition_point(|(k, _)| k.as_str() < folder.as_str());
        if let Some((k, other)) = keys.get(at)
            && k.starts_with(&folder)
        {
            return Err(Error::Usage(format!(
                "the archive has both a file {path:?} and {other:?} under it"
            )));
        }
    }
    Ok(())
}

/// Names Windows can't create, or would read as a device.
pub(crate) fn windows_refuses(component: &str) -> bool {
    const DEVICES: [&str; 32] = [
        "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "COM0", "COM1", "COM2", "COM3", "COM4",
        "COM5", "COM6", "COM7", "COM8", "COM9", "COM¹", "COM²", "COM³", "LPT0", "LPT1", "LPT2",
        "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9", "LPT¹", "LPT²", "LPT³",
    ];
    let stem = component.split('.').next().unwrap_or(component).trim_end();
    component.ends_with(['.', ' '])
        || component.contains(['<', '>', '"', '|', '?', '*'])
        || DEVICES.iter().any(|d| d.eq_ignore_ascii_case(stem))
}

fn destination(dir: &Path, path: &str, overwrite: bool, windows: bool) -> Result<()> {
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
            Some(SYMLINK)
        } else if !last && !meta.is_dir() {
            Some(FILE_IN_THE_WAY)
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
    Ok(())
}

/// As [`destination`], for an empty folder: a folder already there is
/// fine, a file or a link in its place is not.
fn folder_destination(dir: &Path, path: &str, windows: bool) -> Result<()> {
    if windows && path.split('/').any(windows_refuses) {
        return Err(Error::Usage(format!(
            "{path:?} can't be extracted here: Windows doesn't allow that name"
        )));
    }
    let mut at = dir.to_owned();
    for part in path.split('/') {
        at.push(part);
        let Ok(meta) = fs::symlink_metadata(&at) else {
            continue;
        };
        let why = if meta.file_type().is_symlink() {
            SYMLINK
        } else if !meta.is_dir() {
            "is a file, where the archive has a folder"
        } else {
            continue;
        };
        return Err(Error::Usage(format!("{} {why}", at.display())));
    }
    Ok(())
}

/// For each link of `links`, at its destination, whether it leads to a
/// folder; `files` and `folders` are the extract's other destinations, and
/// `dir` the folder it extracts to. A link that leads outside the extract's
/// root, through too many links, or past the paths the extract makes
/// through a link already on disk, refuses the whole extract; so does, when
/// `windows`, a target with a name Windows reads as a device.
fn link_kinds(
    dir: &Path,
    links: &[(LinkEntry, String)],
    files: &[&str],
    folders: &[&str],
    max_hops: u64,
    windows: bool,
) -> Result<Vec<bool>> {
    let placed: Vec<LinkEntry> = links
        .iter()
        .map(|(l, to)| LinkEntry {
            path: to.clone(),
            ..l.clone()
        })
        .collect();
    if windows
        && let Some(l) = placed.iter().find(|l| {
            l.target
                .split('/')
                .filter(|c| !matches!(*c, "." | ".."))
                .any(windows_refuses)
        })
    {
        return Err(Error::Usage(format!(
            "the link {:?} can't be made here: Windows doesn't allow a name in its target {:?}",
            l.path, l.target
        )));
    }
    let tree = crate::links::PathTree::new(&placed, files.iter().copied(), folders.iter().copied());
    let mut r = crate::links::Resolver::new(&tree, max_hops);
    placed
        .iter()
        .map(|l| {
            let at = r
                .resolve(&l.path)
                .map_err(|e| Error::Usage(e.describe(&l.path, max_hops)))?;
            if tree.dangles(&at) {
                through_disk(dir, &l.path, &tree.held_path(&at), tree.beyond_names(&at))?;
            }
            Ok(tree.is_folder(&at))
        })
        .collect()
}

/// Refuse the link at `path` when the names past what the extract makes,
/// from `held` below `dir`, go through a link already on disk: it isn't
/// the archive's, so it may lead anywhere. A name that isn't there, or a
/// file, ends the walk.
fn through_disk<'a>(
    dir: &Path,
    path: &str,
    held: &str,
    names: impl Iterator<Item = &'a str>,
) -> Result<()> {
    let mut at = dir.to_owned();
    at.extend(held.split('/').filter(|c| !c.is_empty()));
    for name in names {
        at.push(name);
        match fs::symlink_metadata(&at) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(Error::Usage(format!(
                    "the link {path:?} leads through {}, a link the archive doesn't hold",
                    at.display()
                )));
            }
            Ok(m) if m.is_dir() => {}
            _ => break,
        }
    }
    Ok(())
}

/// What [`Staging::link`] makes.
struct LinkToMake<'a> {
    target: &'a str,
    /// Whether it leads to a folder, which Windows makes differently.
    #[cfg_attr(not(windows), allow(dead_code))]
    dir_link: bool,
    /// Replace what is at its path (the link itself, never through it).
    overwrite: bool,
    /// Its times, owner and group, as extract sets them.
    want: crate::restore::Wanted,
}

const SYMLINK: &str = "is a symbolic link; lysis doesn't extract through one";
const FILE_IN_THE_WAY: &str = "is a file, but the archive has files under it";

/// Where extracted files go: made in a folder as temp files, then moved into
/// place, or all removed.
trait Staging {
    /// A new temp file in the folder `dirs` (made as needed, never through
    /// a symbolic link), and its slot for [`Self::commit`].
    fn stage(&mut self, dirs: &[&str]) -> Result<(fs::File, usize)>;
    /// Make the folder `dirs` and those on its way, never through a
    /// symbolic link; one already there is fine.
    fn folder(&mut self, dirs: &[&str]) -> Result<()>;
    /// The folder `dirs`, opened again without following a link, when this
    /// extract made it and it is still its own, so its metadata can be
    /// set; none otherwise.
    fn made(&mut self, dirs: &[&str]) -> Result<Option<fs::File>>;
    /// A new temp name in the folder `dirs` that is a hard link to the
    /// temp file in `from`, and its slot; none when the link can't be made
    /// there, such as on another file system or past a link limit.
    fn stage_hard_link(&mut self, dirs: &[&str], from: usize) -> Result<Option<usize>>;
    /// Move the temp file in `slot` to `name` in its folder.
    fn commit(&mut self, slot: usize, name: &str, overwrite: bool) -> Result<()>;
    /// Refuse, before anything is written, when links can't be made here.
    fn can_link(&mut self) -> Result<()>;
    /// Make the symbolic link `name` in the folder `dirs` (made as needed,
    /// never through a link). Gives why its owner couldn't be set, if it
    /// couldn't.
    fn link(
        &mut self,
        dirs: &[&str],
        name: &str,
        link: &LinkToMake<'_>,
        tally: &mut crate::restore::Tally,
    ) -> Result<Option<String>>;
    /// Remove every temp file not yet moved, and the folders this made.
    fn abandon(&mut self);
}

fn extract_to(
    reader: &mut dyn Extract,
    place: &mut dyn Staging,
    dir: &Path,
    opts: &ExtractOptions,
) -> Result<ExtractReport> {
    let all: Vec<&str> = reader
        .entries()
        .iter()
        .map(|e| e.path.as_str())
        .chain(reader.folders().iter().map(|f| f.path.as_str()))
        .chain(reader.links().iter().map(|l| l.path.as_str()))
        .collect();
    let wanted = wanted(&all, &opts.paths)?;
    check_renames(&all, &opts.renames)?;
    let picked = |p: &str| wanted.is_empty() || wanted.iter().any(|w| under(p, w));
    let entries: Vec<(FileEntry, String)> = reader
        .entries()
        .iter()
        .filter(|e| picked(&e.path))
        .map(|e| Ok((e.clone(), renamed(&e.path, &opts.renames)?)))
        .collect::<Result<_>>()?;
    let mut folders_on_the_way = Vec::new();
    let mut folders: Vec<(FolderEntry, String)> = reader
        .folders()
        .iter()
        .filter(|f| picked(&f.path))
        .map(|f| Ok((f.clone(), renamed(&f.path, &opts.renames)?)))
        .collect::<Result<_>>()?;
    let links: Vec<(LinkEntry, String)> = if opts.skip_links {
        Vec::new()
    } else {
        reader
            .links()
            .iter()
            .filter(|l| picked(&l.path))
            .map(|l| Ok((l.clone(), renamed(&l.path, &opts.renames)?)))
            .collect::<Result<_>>()?
    };
    if !wanted.is_empty() {
        on_the_way(
            reader.folders(),
            &entries,
            &folders,
            &links,
            &picked,
            opts,
            &mut folders_on_the_way,
        );
        folders.append(&mut folders_on_the_way);
    }
    let paths: Vec<&str> = entries
        .iter()
        .map(|(_, to)| to.as_str())
        .chain(folders.iter().map(|(_, to)| to.as_str()))
        .chain(links.iter().map(|(_, to)| to.as_str()))
        .collect();
    let folder_list: Vec<&str> = folders.iter().map(|(_, to)| to.as_str()).collect();
    collisions(
        &paths,
        &folder_list,
        cfg!(any(windows, target_os = "macos")),
    )?;
    // The archive may be hostile, and a rename moves a link but not its
    // target text: each link must still lead inside, as it lands.
    let file_paths: Vec<&str> = entries.iter().map(|(_, to)| to.as_str()).collect();
    let folder_paths: Vec<&str> = folders.iter().map(|(_, to)| to.as_str()).collect();
    let placed = link_kinds(
        dir,
        &links,
        &file_paths,
        &folder_paths,
        reader.max_link_hops(),
        cfg!(windows),
    )?;
    for (_, p) in &entries {
        destination(dir, p, opts.overwrite, cfg!(windows))?;
    }
    for (_, p) in &folders {
        folder_destination(dir, p, cfg!(windows))?;
    }
    for (_, p) in &links {
        destination(dir, p, opts.overwrite, cfg!(windows))?;
    }
    if !links.is_empty() {
        place.can_link()?;
    }
    let mut tally = crate::restore::Tally::default();
    let names = crate::names::Names::system();
    let result = stage_and_commit(reader, place, &entries, &folders, opts, &mut tally).and_then(
        |mut report| {
            // After every file, so nothing is ever written through one.
            for ((entry, to), dir_link) in links.iter().zip(placed) {
                let mut parts: Vec<&str> = to.split('/').collect();
                let name = parts.pop().unwrap_or_default();
                let want = crate::restore::wanted(
                    &opts.restore,
                    entry.modified,
                    None,
                    entry.meta.as_ref(),
                    names,
                    &mut tally,
                );
                // A link gets no extended attributes or security
                // descriptor: either would be set on what it points to.
                let made = LinkToMake {
                    target: &entry.target,
                    dir_link,
                    overwrite: opts.overwrite,
                    want: crate::restore::Wanted {
                        xattrs: Vec::new(),
                        win_security: None,
                        ..want
                    },
                };
                if let Some(why) = place.link(&parts, name, &made, &mut tally)? {
                    tally.unset(why);
                }
                report.links += 1;
            }
            // Last, once nothing more goes into any folder.
            finish_folders(reader, place, &folders, opts, &mut tally)?;
            report.notes = tally.notes();
            Ok(report)
        },
    );
    if result.is_err() {
        place.abandon();
    }
    result
}

/// The folders not picked that lie on the way to a picked path, with
/// where they land, into `out`: made anyway, they get their own metadata
/// too. One whose renamed path is already a picked folder's, whose rename
/// fails, or under which nothing lands after the renames, is left out.
fn on_the_way(
    all: &[FolderEntry],
    entries: &[(FileEntry, String)],
    folders: &[(FolderEntry, String)],
    links: &[(LinkEntry, String)],
    picked: &dyn Fn(&str) -> bool,
    opts: &ExtractOptions,
    out: &mut Vec<(FolderEntry, String)>,
) {
    let sources: std::collections::HashSet<&str> = entries
        .iter()
        .map(|(e, _)| e.path.as_str())
        .chain(folders.iter().map(|(f, _)| f.path.as_str()))
        .chain(links.iter().map(|(l, _)| l.path.as_str()))
        .flat_map(|p| p.match_indices('/').map(|(i, _)| &p[..i]))
        .collect();
    let landing: std::collections::BTreeSet<&str> = entries
        .iter()
        .map(|(_, to)| to.as_str())
        .chain(folders.iter().map(|(_, to)| to.as_str()))
        .chain(links.iter().map(|(_, to)| to.as_str()))
        .collect();
    let taken: std::collections::HashSet<&str> =
        folders.iter().map(|(_, to)| to.as_str()).collect();
    for f in all
        .iter()
        .filter(|f| sources.contains(f.path.as_str()) && !picked(&f.path))
    {
        let Ok(to) = renamed(&f.path, &opts.renames) else {
            continue;
        };
        let under = format!("{to}/");
        let lands = landing
            .range(under.as_str()..)
            .next()
            .is_some_and(|l| l.starts_with(&under));
        if lands && !taken.contains(to.as_str()) {
            out.push((f.clone(), to));
        }
    }
}

/// Stage every file and make every folder, then move the files into
/// place, each file's metadata set before its move and its security
/// descriptor right after. A folder's metadata waits for
/// [`finish_folders`].
fn stage_and_commit(
    reader: &mut dyn Extract,
    place: &mut dyn Staging,
    entries: &[(FileEntry, String)],
    folders: &[(FolderEntry, String)],
    opts: &ExtractOptions,
    tally: &mut crate::restore::Tally,
) -> Result<ExtractReport> {
    let names = crate::names::Names::system();
    let mut report = ExtractReport::default();
    let mut staged = Vec::with_capacity(entries.len());
    // Each link group's first staged name: its slot.
    let mut firsts: BTreeMap<u64, usize> = BTreeMap::new();
    for (entry, to) in entries {
        let mut parts: Vec<&str> = to.split('/').collect();
        let name = parts.pop().unwrap_or_default();
        let group = entry.link_group.filter(|_| !opts.copy_hard_links);
        if let Some(&from) = group.and_then(|g| firsts.get(&g)) {
            // It shares the first name's file, so its metadata too.
            if let Some(slot) = place.stage_hard_link(&parts, from)? {
                staged.push((slot, name, None));
                continue;
            }
            tally.link_copied();
        }
        let (mut file, slot) = place.stage(&parts)?;
        if let Some(g) = group {
            firsts.entry(g).or_insert(slot);
        }
        report.bytes += reader.extract(&entry.path, &mut file)?;
        // Before the times are set, which writing a stream would change.
        let mark = opts.mark_of_the_web.as_deref();
        write_streams(reader, &file, entry.meta.as_ref(), Some(mark), opts, tally)?;
        let mut want = crate::restore::wanted(
            &opts.restore,
            entry.modified,
            entry.mode,
            entry.meta.as_ref(),
            names,
            tally,
        );
        // The temp file is made 0600; a file with no mode to set gets what
        // a new file would.
        want.mode = want.mode.or(Some(opts.restore.file_default()));
        let sd = want.win_security.take();
        crate::restore::apply(&file, &want, tally)?;
        file.sync_all()?;
        // Only a file with a descriptor to apply stays open.
        staged.push((slot, name, sd.map(|sd| (file, sd))));
    }
    // Before any file moves into place, so a failure leaves nothing.
    for (_, p) in folders {
        place.folder(&p.split('/').collect::<Vec<_>>())?;
        report.folders += 1;
    }
    let mut security = Vec::new();
    for (slot, name, later) in staged {
        place.commit(slot, name, opts.overwrite)?;
        security.extend(later);
        report.files += 1;
    }
    // Once every name is in place, so a list can't stop a move, a hard
    // link's included.
    for (file, sd) in security {
        crate::restore::apply_security(&file, &sd, tally);
    }
    Ok(report)
}

/// Set each folder's metadata, once every file and link is in place, so
/// a read-only mode or an access list can't stop the rest and no entry
/// moved in changes its time. Only a folder this extract made gets it,
/// deepest first, its security descriptor set exactly as recorded, so
/// nothing spreads to what it holds.
fn finish_folders(
    reader: &mut dyn Extract,
    place: &mut dyn Staging,
    folders: &[(FolderEntry, String)],
    opts: &ExtractOptions,
    tally: &mut crate::restore::Tally,
) -> Result<()> {
    let names = crate::names::Names::system();
    let mut order: Vec<&(FolderEntry, String)> = folders.iter().collect();
    order.sort_by_key(|(_, p)| std::cmp::Reverse(p.split('/').count()));
    for (entry, p) in order {
        let parts: Vec<&str> = p.split('/').collect();
        let Some(dir) = place.made(&parts)? else {
            continue;
        };
        write_streams(reader, &dir, entry.meta.as_ref(), None, opts, tally)?;
        let mut want = crate::restore::wanted(
            &opts.restore,
            entry.modified,
            entry.mode,
            entry.meta.as_ref(),
            names,
            tally,
        );
        let sd = want.win_security.take();
        crate::restore::apply(&dir, &want, tally)?;
        // Only Windows has one to set.
        sd.iter()
            .for_each(|sd| crate::restore::apply_folder_security(&dir, sd, tally));
    }
    Ok(())
}

/// The name Windows gives the mark of the web.
pub const ZONE_IDENTIFIER: &str = "Zone.Identifier";

/// The largest mark of the web read to compare its zone; a larger one
/// counts as one that names no zone.
const MOST_MARK: u64 = 64 * 1024;

/// The zone a mark of the web names, read so strictly that Windows can
/// only read the same: ASCII, one `[ZoneTransfer]` section, one `ZoneId`
/// line in it and none anywhere else, and a value of 0 (this computer) to
/// 4 (restricted sites) in digits. None for anything else, which then
/// counts as naming no zone.
#[must_use]
pub fn zone_of(mark: &[u8]) -> Option<u32> {
    if !mark.is_ascii() || mark.contains(&0) {
        return None;
    }
    let text = std::str::from_utf8(mark).ok()?;
    let mut sections = 0;
    let mut zone = None;
    let mut ids = 0;
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            sections += 1;
            if !line.eq_ignore_ascii_case("[ZoneTransfer]") {
                return None;
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case("ZoneId") {
            ids += 1;
            let value = value.trim();
            let digits = !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit());
            zone = digits.then(|| value.parse::<u32>().ok()).flatten();
            // A ZoneId before the section isn't one Windows reads.
            if sections == 0 {
                return None;
            }
        }
    }
    (sections == 1 && ids == 1)
        .then_some(zone)
        .flatten()
        .filter(|z| *z <= 4)
}

/// The mark a file extracted from an archive marked `archive` gets, when
/// its own recorded mark names the zone `own`: the archive's, unless `own`
/// is stricter, then one made for `own`, never the recorded bytes. An
/// archive mark that names no zone counts as the internet's (3).
fn mark_to_write(archive: &[u8], own: Option<u32>) -> std::borrow::Cow<'_, [u8]> {
    let floor = zone_of(archive).unwrap_or(3);
    match own {
        Some(z) if z > floor => mark_for(z).into(),
        _ => archive.into(),
    }
}

/// Whether `name` names a mark of the web, as NTFS compares stream names.
pub(crate) fn is_mark_name(name: &str) -> bool {
    crate::container::same_stream(name, ZONE_IDENTIFIER)
}

/// The mark of the web `src` holds, as a plain mark of its zone with no
/// download addresses: `mark-addresses: drop`. A mark whose zone can't be
/// read, or past 64 KiB, gives the restricted zone's, as Windows might
/// read it as any zone and none is stricter.
///
/// # Errors
///
/// When `src` can't be read.
pub(crate) fn plain_mark(src: &mut dyn std::io::Read) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    src.take(MOST_MARK + 1).read_to_end(&mut bytes)?;
    let zone = Some(bytes)
        .filter(|b| b.len() as u64 <= MOST_MARK)
        .and_then(|b| zone_of(&b));
    Ok(mark_for(zone.unwrap_or(UNREAD_ZONE)))
}

/// The zone a file's own mark gets when `mark-addresses: drop` can't read
/// its zone: restricted, the strictest, so dropping addresses never lowers
/// a mark Windows might read as any zone.
const UNREAD_ZONE: u32 = 4;

/// A mark of the web for `zone`, as Windows writes one.
fn mark_for(zone: u32) -> Vec<u8> {
    format!("[ZoneTransfer]\r\nZoneId={zone}\r\n").into_bytes()
}

/// The mark of the web on the archive file at `archive`, its
/// `Zone.Identifier` stream, on Windows: what Windows put on it when it
/// came from the internet, for [`ExtractOptions::mark_of_the_web`]. An
/// archive with no mark, or on a file system without streams, gives none;
/// a mark that can't be read, or is past 64 KiB, gives the internet's, so
/// an error never leaves files unmarked.
#[cfg(windows)]
#[must_use]
pub fn mark_of_the_web(archive: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    /// ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED, ERROR_INVALID_PARAMETER:
    /// a file system without streams.
    const NO_STREAMS: [i32; 3] = [1, 50, 87];
    let internet = || Some(mark_for(3));
    let file = match fs::File::open(archive) {
        Ok(f) => f,
        // No archive to extract, so no files to mark.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(_) => return internet(),
    };
    let stream = match lysis_winfs::open_stream(&file, ZONE_IDENTIFIER, false) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) if e.raw_os_error().is_some_and(|c| NO_STREAMS.contains(&c)) => return None,
        Err(_) => return internet(),
    };
    let mut bytes = Vec::new();
    match stream.take(MOST_MARK + 1).read_to_end(&mut bytes) {
        Ok(_) if bytes.len() as u64 <= MOST_MARK => Some(bytes),
        _ => internet(),
    }
}

/// Only Windows marks files from the internet.
#[cfg(not(windows))]
#[must_use]
pub const fn mark_of_the_web(_archive: &Path) -> Option<Vec<u8>> {
    None
}

/// What goes in an extracted entry's streams: the recorded ones, when
/// `restore` asks for them, and for a file the mark of the web. Only
/// Windows writes what they hold; elsewhere they are only counted.
#[cfg_attr(not(windows), allow(dead_code))]
enum StreamOut<'a> {
    /// A recorded stream, as its content.
    Recorded(&'a crate::format::NamedStream),
    /// A mark of the web: the archive's own, or one made for a stricter
    /// zone recorded for the file.
    Mark(std::borrow::Cow<'a, [u8]>),
    /// A recorded mark, made again as a plain mark of its zone:
    /// `mark-addresses: drop`.
    Plain(Vec<u8>),
}

/// Write the streams `meta` records into `target`, and for a file (`mark`
/// is `Some`) the archive's mark of the web if it has one, where the system
/// holds streams; elsewhere count the recorded ones. A file whose recorded
/// mark names a stricter zone than the archive's gets a mark of that zone,
/// made here, so no recorded bytes take the archive's mark's place. A
/// stream that can't be written is counted in a note, as the mark is.
fn write_streams(
    reader: &mut dyn Extract,
    target: &fs::File,
    meta: Option<&crate::format::EntryMetadata>,
    mark: Option<Option<&[u8]>>,
    opts: &ExtractOptions,
    tally: &mut crate::restore::Tally,
) -> Result<()> {
    let recorded: &[crate::format::NamedStream] = if opts.restore.streams {
        meta.and_then(|m| m.streams.as_deref()).unwrap_or_default()
    } else {
        &[]
    };
    let (marks, others): (Vec<_>, Vec<_>) = recorded.iter().partition(|s| is_mark_name(&s.name));
    let mut out: Vec<StreamOut<'_>> = others.into_iter().map(StreamOut::Recorded).collect();
    let own = marks.first().copied();
    // The mark goes last, so no recorded stream of a name Windows takes
    // for it can overwrite it.
    match (mark.flatten(), own) {
        (Some(archive), own) => {
            let zone = match own {
                Some(s) => recorded_zone(reader, s)?,
                None => None,
            };
            out.push(StreamOut::Mark(if opts.drop_mark_addresses {
                let floor = zone_of(archive).unwrap_or(3);
                mark_for(zone.map_or(floor, |z| z.max(floor))).into()
            } else {
                mark_to_write(archive, zone)
            }));
        }
        (None, Some(s)) if opts.drop_mark_addresses => {
            let zone = recorded_zone(reader, s)?.unwrap_or(UNREAD_ZONE);
            out.push(StreamOut::Plain(mark_for(zone)));
        }
        (None, Some(s)) => out.push(StreamOut::Recorded(s)),
        (None, None) => {}
    }
    put_streams(reader, target, out, tally)
}

/// The zone the recorded mark `s` names, if it is one Windows reads the
/// same and no bigger than 64 KiB.
fn recorded_zone(reader: &mut dyn Extract, s: &crate::format::NamedStream) -> Result<Option<u32>> {
    if reader
        .content_size(&s.content)
        .is_none_or(|n| n > MOST_MARK)
    {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    reader.extract_content(&s.content, &mut bytes)?;
    Ok(zone_of(&bytes))
}

/// Write `out` into `target`'s streams, each error counted in `tally`.
#[cfg(windows)]
fn put_streams(
    reader: &mut dyn Extract,
    target: &fs::File,
    out: Vec<StreamOut<'_>>,
    tally: &mut crate::restore::Tally,
) -> Result<()> {
    for o in out {
        match o {
            StreamOut::Recorded(s) => {
                let written = create_stream(target, &s.name).and_then(|mut w| {
                    reader.extract_content(&s.content, &mut w)?;
                    Ok(w.sync_all()?)
                });
                if let Err(e) = written {
                    tally.stream_unset(e.to_string());
                }
            }
            StreamOut::Mark(bytes) => {
                if let Err(e) = put_mark(target, &bytes) {
                    tally.mark_unset(e.to_string());
                }
            }
            StreamOut::Plain(bytes) => {
                if let Err(e) = put_mark(target, &bytes) {
                    tally.stream_unset(e.to_string());
                }
            }
        }
    }
    Ok(())
}

/// This system's files hold no streams: count the recorded ones.
#[cfg(not(windows))]
#[allow(clippy::unnecessary_wraps)]
fn put_streams(
    _reader: &mut dyn Extract,
    _target: &fs::File,
    out: Vec<StreamOut<'_>>,
    tally: &mut crate::restore::Tally,
) -> Result<()> {
    tally.streams_skipped(
        out.iter()
            .filter(|o| matches!(o, StreamOut::Recorded(_) | StreamOut::Plain(_)))
            .count(),
    );
    Ok(())
}

/// Write `bytes` as `target`'s mark of the web, under its own name.
#[cfg(windows)]
fn put_mark(target: &fs::File, bytes: &[u8]) -> Result<()> {
    let mut w = create_stream(target, ZONE_IDENTIFIER)?;
    w.write_all(bytes)?;
    Ok(w.sync_all()?)
}

/// The stream `name` of `target`, made or emptied, through its handle.
#[cfg(windows)]
fn create_stream(target: &fs::File, name: &str) -> Result<fs::File> {
    Ok(lysis_winfs::open_stream(target, name, true)?)
}

/// A temp file name no other run is likely to pick.
fn temp_name() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    format!(
        ".lysis-{}-{}-{nanos:08x}.part",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

#[cfg(unix)]
mod imp {
    use std::fs::File;
    use std::os::fd::OwnedFd;
    use std::path::{Path, PathBuf};

    use rustix::fs::{
        AtFlags, Gid, Mode, OFlags, Timespec, Timestamps, UTIME_OMIT, Uid, chownat, linkat,
        mkdirat, openat, renameat, statat, symlinkat, unlinkat, utimensat,
    };
    use rustix::io::Errno;

    use super::{FILE_IN_THE_WAY, LinkToMake, SYMLINK, Staging, temp_name};
    use crate::error::{Error, Result};

    /// Folders are opened one at a time from `root` with `O_NOFOLLOW`, so
    /// a symbolic link anywhere below `root` stops the walk.
    pub struct Place {
        root: OwnedFd,
        root_path: PathBuf,
        /// Temp files not yet moved: their folder and name.
        staged: Vec<Option<(Vec<String>, String)>>,
        /// Each staged temp file's device and inode, as made, so a hard
        /// link is only ever made to this extract's own file.
        staged_ids: Vec<(u64, u64)>,
        /// Folders this made, in the order made.
        made: Vec<Vec<String>>,
        /// Each folder this made, with its device and inode as made, so
        /// one swapped in later is never taken for it.
        made_ids: std::collections::HashMap<Vec<String>, (u64, u64)>,
    }

    fn strs(v: &[String]) -> Vec<&str> {
        v.iter().map(String::as_str).collect()
    }

    fn io(e: Errno) -> Error {
        Error::Io(e.into())
    }

    /// Whether only this user can add, remove or rename names in the
    /// folder `at`: it is theirs, and others can't write in it, or it has
    /// the sticky bit, which lets no one else remove their names.
    fn private(at: &OwnedFd) -> bool {
        const STICKY: u32 = 0o1000;
        rustix::fs::fstat(at).is_ok_and(|st| {
            #[allow(clippy::useless_conversion)] // a u16 on some systems
            let mode = u32::from(st.st_mode);
            st.st_uid == rustix::process::geteuid().as_raw()
                && (mode & 0o022 == 0 || mode & STICKY != 0)
        })
    }

    /// `t` for `utimensat`, or left as it is.
    fn timespec(t: Option<std::time::SystemTime>) -> Timespec {
        t.map_or(
            Timespec {
                tv_sec: 0,
                tv_nsec: UTIME_OMIT,
            },
            |t| {
                let since = t.duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
                Timespec {
                    tv_sec: i64::try_from(since.as_secs()).unwrap_or(i64::MAX),
                    tv_nsec: since.subsec_nanos().into(),
                }
            },
        )
    }

    impl Place {
        pub fn open(dir: &Path) -> Result<Self> {
            let root = rustix::fs::open(
                dir,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(io)?;
            Ok(Self {
                root,
                root_path: dir.to_owned(),
                staged: Vec::new(),
                staged_ids: Vec::new(),
                made: Vec::new(),
                made_ids: std::collections::HashMap::new(),
            })
        }

        fn shown(&self, dirs: &[&str]) -> String {
            let mut p = self.root_path.clone();
            p.extend(dirs);
            p.display().to_string()
        }

        /// The folder `dirs` below the root, made if `make`.
        fn descend(&mut self, dirs: &[&str], make: bool) -> Result<OwnedFd> {
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let mut at = openat(&self.root, ".", flags, Mode::empty()).map_err(io)?;
            for (i, &d) in dirs.iter().enumerate() {
                let mut made = false;
                let next = match openat(&at, d, flags, Mode::empty()) {
                    Err(Errno::NOENT) if make => {
                        match mkdirat(&at, d, Mode::from_raw_mode(0o777)) {
                            Ok(()) => made = true,
                            Err(Errno::EXIST) => {}
                            Err(e) => return Err(io(e)),
                        }
                        openat(&at, d, flags, Mode::empty())
                    }
                    other => other,
                };
                at = match next {
                    Ok(fd) => fd,
                    Err(Errno::LOOP | Errno::NOTDIR) => {
                        let link = statat(&at, d, AtFlags::SYMLINK_NOFOLLOW)
                            .is_ok_and(|st| st.st_mode & 0o170_000 == 0o120_000);
                        let why = if link { SYMLINK } else { FILE_IN_THE_WAY };
                        return Err(Error::Usage(format!("{} {why}", self.shown(&dirs[..=i]))));
                    }
                    Err(e) => return Err(io(e)),
                };
                if made {
                    let path: Vec<String> = dirs[..=i].iter().map(|s| (*s).to_owned()).collect();
                    let st = rustix::fs::fstat(&at).map_err(io)?;
                    self.made_ids.insert(path.clone(), (st.st_dev, st.st_ino));
                    self.made.push(path);
                }
            }
            Ok(at)
        }
    }

    impl Staging for Place {
        fn stage(&mut self, dirs: &[&str]) -> Result<(File, usize)> {
            let at = self.descend(dirs, true)?;
            let flags =
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            loop {
                let name = temp_name();
                match openat(&at, name.as_str(), flags, Mode::from_raw_mode(0o600)) {
                    Ok(fd) => {
                        let st = rustix::fs::fstat(&fd).map_err(|e| {
                            let _ = unlinkat(&at, name.as_str(), AtFlags::empty());
                            io(e)
                        })?;
                        self.staged
                            .push(Some((dirs.iter().map(|s| (*s).to_owned()).collect(), name)));
                        self.staged_ids.push((st.st_dev, st.st_ino));
                        return Ok((File::from(fd), self.staged.len() - 1));
                    }
                    Err(Errno::EXIST) => {}
                    Err(e) => return Err(io(e)),
                }
            }
        }

        fn folder(&mut self, dirs: &[&str]) -> Result<()> {
            self.descend(dirs, true)?;
            Ok(())
        }

        fn made(&mut self, dirs: &[&str]) -> Result<Option<File>> {
            let key: Vec<String> = dirs.iter().map(|s| (*s).to_owned()).collect();
            let Some(&id) = self.made_ids.get(&key) else {
                return Ok(None);
            };
            let at = self.descend(dirs, false)?;
            // A folder swapped in since mkdirat, another of this extract's
            // own among them, isn't this one: it is the same device and
            // inode, and belongs to this process's user.
            let me = rustix::process::geteuid().as_raw();
            let ours = rustix::fs::fstat(&at)
                .is_ok_and(|st| (st.st_dev, st.st_ino, st.st_uid) == (id.0, id.1, me));
            Ok(ours.then(|| File::from(at)))
        }

        fn stage_hard_link(&mut self, dirs: &[&str], from: usize) -> Result<Option<usize>> {
            let Some((from_dirs, from_name)) = self.staged.get(from).cloned().flatten() else {
                return Err(Error::Usage("nothing staged in that slot".into()));
            };
            let id = self.staged_ids[from];
            let src = self.descend(&strs(&from_dirs), false)?;
            let at = self.descend(dirs, true)?;
            loop {
                let name = temp_name();
                // linkat without AT_SYMLINK_FOLLOW links the name itself.
                match linkat(
                    &src,
                    from_name.as_str(),
                    &at,
                    name.as_str(),
                    AtFlags::empty(),
                ) {
                    Ok(()) => {}
                    Err(Errno::EXIST) => continue,
                    Err(_) => return Ok(None),
                }
                // The name linked to must still be this extract's own file.
                let st = statat(&at, name.as_str(), AtFlags::SYMLINK_NOFOLLOW);
                if !st.is_ok_and(|st| (st.st_dev, st.st_ino) == id) {
                    let _ = unlinkat(&at, name.as_str(), AtFlags::empty());
                    return Err(Error::Usage(format!(
                        "{} changed while it was extracted",
                        self.shown(&strs(&from_dirs))
                    )));
                }
                self.staged
                    .push(Some((dirs.iter().map(|s| (*s).to_owned()).collect(), name)));
                self.staged_ids.push(id);
                return Ok(Some(self.staged.len() - 1));
            }
        }

        fn commit(&mut self, slot: usize, name: &str, overwrite: bool) -> Result<()> {
            let Some((dirs, temp)) = self.staged.get_mut(slot).and_then(Option::take) else {
                return Err(Error::Usage("nothing staged in that slot".into()));
            };
            let at = self.descend(&strs(&dirs), false)?;
            let moved = if overwrite {
                renameat(&at, temp.as_str(), &at, name)
            } else {
                rename_noreplace(&at, &temp, name)
            };
            moved.map_err(|e| {
                let _ = unlinkat(&at, temp.as_str(), AtFlags::empty());
                let mut shown = strs(&dirs);
                shown.push(name);
                if e == Errno::EXIST {
                    Error::Usage(format!(
                        "{} already exists (--overwrite replaces it)",
                        self.shown(&shown)
                    ))
                } else {
                    io(e)
                }
            })
        }

        fn can_link(&mut self) -> Result<()> {
            Ok(())
        }

        fn link(
            &mut self,
            dirs: &[&str],
            name: &str,
            link: &LinkToMake<'_>,
            _tally: &mut crate::restore::Tally,
        ) -> Result<Option<String>> {
            let at = self.descend(dirs, true)?;
            let mut shown = dirs.to_vec();
            shown.push(name);
            // Made under a name of its own, its time set there, then moved
            // into place: a rename replaces the name itself, link or file,
            // and refuses a folder; without --overwrite it replaces nothing.
            let temp = loop {
                let temp = temp_name();
                match symlinkat(link.target, &at, temp.as_str()) {
                    Ok(()) => break temp,
                    Err(Errno::EXIST) => {}
                    Err(e) => return Err(io(e)),
                }
            };
            let undo = |e: Error| {
                let _ = unlinkat(&at, temp.as_str(), AtFlags::empty());
                e
            };
            // Its owner first, then its times; a link has no mode of its
            // own to set. The owner is set by name, so only in a folder no
            // one else can swap the name in: theirs could be a hard link
            // to a file this user may change the owner of.
            let unset = link.want.owner.and_then(|(uid, gid)| {
                if !private(&at) {
                    return Some(
                        "a link's folder is one other users can write in, so its owner isn't set there"
                            .into(),
                    );
                }
                chownat(
                    &at,
                    temp.as_str(),
                    uid.map(Uid::from_raw),
                    gid.map(Gid::from_raw),
                    AtFlags::SYMLINK_NOFOLLOW,
                )
                .err()
                .map(|e| io(e).to_string())
            });
            if link.want.modified.is_some() || link.want.accessed.is_some() {
                let times = Timestamps {
                    last_access: timespec(link.want.accessed),
                    last_modification: timespec(link.want.modified),
                };
                utimensat(&at, temp.as_str(), &times, AtFlags::SYMLINK_NOFOLLOW)
                    .map_err(|e| undo(io(e)))?;
            }
            let moved = if link.overwrite {
                renameat(&at, temp.as_str(), &at, name)
            } else {
                rename_noreplace(&at, &temp, name)
            };
            moved.map_err(|e| {
                undo(if e == Errno::EXIST {
                    Error::Usage(format!(
                        "{} already exists (--overwrite replaces it)",
                        self.shown(&shown)
                    ))
                } else {
                    Error::Usage(format!("{}: {}", self.shown(&shown), io(e)))
                })
            })?;
            Ok(unset)
        }

        fn abandon(&mut self) {
            for (dirs, temp) in std::mem::take(&mut self.staged).into_iter().flatten() {
                if let Ok(at) = self.descend(&strs(&dirs), false) {
                    let _ = unlinkat(&at, temp.as_str(), AtFlags::empty());
                }
            }
            for made in std::mem::take(&mut self.made).into_iter().rev() {
                let (last, parent) = made.split_last().expect("a made folder has a name");
                if let Ok(at) = self.descend(&strs(parent), false) {
                    // Fails, and so stays, if anything else is in it.
                    let _ = unlinkat(&at, last.as_str(), AtFlags::REMOVEDIR);
                }
            }
        }
    }

    /// Rename without replacing: `renameat2` with `RENAME_NOREPLACE` where
    /// there is one, else a hard link and an unlink, which fails the same
    /// way when the name exists.
    fn rename_noreplace(at: &OwnedFd, temp: &str, name: &str) -> rustix::io::Result<()> {
        #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
        match rustix::fs::renameat_with(at, temp, at, name, rustix::fs::RenameFlags::NOREPLACE) {
            Err(Errno::INVAL | Errno::NOSYS) => {}
            done => return done,
        }
        rustix::fs::linkat(at, temp, at, name, AtFlags::empty())?;
        unlinkat(at, temp, AtFlags::empty())
    }

    #[cfg(test)]
    mod tests {
        use super::{Place, Staging};

        #[test]
        fn a_hard_link_is_made_only_to_the_file_staged() {
            let dir = tempfile::tempdir().expect("dir");
            let mut place = Place::open(dir.path()).expect("open");
            let (_, slot) = place.stage(&["a"]).expect("stage");
            let e = place.stage_hard_link(&["b"], 9).expect_err("no slot");
            assert!(e.to_string().contains("nothing staged"), "{e}");
            // Another file put where the temp file was isn't linked to.
            let (_, name) = place.staged[slot].clone().expect("staged");
            let temp = dir.path().join("a").join(&name);
            std::fs::write(dir.path().join("other"), "x").expect("write");
            std::fs::rename(dir.path().join("other"), &temp).expect("swap");
            let e = place.stage_hard_link(&["b"], slot).expect_err("refused");
            assert!(e.to_string().contains("changed while"), "{e}");
            // One that is gone can't be linked to: the caller copies.
            std::fs::remove_file(&temp).expect("rm");
            assert_eq!(place.stage_hard_link(&["b"], slot).expect("none"), None);
            place.abandon();
        }
    }
}

#[cfg(not(unix))]
mod imp {
    use std::fs::{self, File};
    use std::path::{Path, PathBuf};

    use tempfile::TempPath;

    use super::{FILE_IN_THE_WAY, LinkToMake, SYMLINK, Staging, temp_name};
    use crate::error::{Error, Result};

    /// Folders are walked by path, each checked for a link before use and
    /// again before the move.
    pub struct Place {
        root: PathBuf,
        staged: Vec<Option<(Vec<String>, TempPath)>>,
        /// Each staged temp file's volume and file id, as made, so a hard
        /// link is only ever made to this extract's own file.
        staged_ids: Vec<(u64, u128)>,
        made: Vec<PathBuf>,
        /// Each folder this made, with its volume and file id as made, so
        /// one swapped in later is never taken for it.
        made_ids: std::collections::HashMap<PathBuf, (u32, u64)>,
    }

    impl Place {
        pub fn open(dir: &Path) -> Result<Self> {
            Ok(Self {
                root: dir.to_owned(),
                staged: Vec::new(),
                staged_ids: Vec::new(),
                made: Vec::new(),
                made_ids: std::collections::HashMap::new(),
            })
        }

        fn walk(&mut self, dirs: &[String], make: bool) -> Result<PathBuf> {
            let mut at = self.root.clone();
            for d in dirs {
                at.push(d);
                match fs::symlink_metadata(&at) {
                    Ok(m) if m.file_type().is_symlink() => {
                        return Err(Error::Usage(format!("{} {SYMLINK}", at.display())));
                    }
                    Ok(m) if !m.is_dir() => {
                        return Err(Error::Usage(format!("{} {FILE_IN_THE_WAY}", at.display())));
                    }
                    Ok(_) => {}
                    Err(e) if make && e.kind() == std::io::ErrorKind::NotFound => {
                        fs::create_dir(&at)?;
                        if let Ok(id) = open_folder(&at, 0).and_then(|f| lysis_winfs::file_id(&f)) {
                            self.made_ids.insert(at.clone(), id);
                        }
                        self.made.push(at.clone());
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            Ok(at)
        }
    }

    impl Staging for Place {
        fn stage(&mut self, dirs: &[&str]) -> Result<(File, usize)> {
            let owned: Vec<String> = dirs.iter().map(|s| (*s).to_owned()).collect();
            let at = self.walk(&owned, true)?;
            let tmp = tempfile::Builder::new()
                .prefix(&temp_name())
                .tempfile_in(&at)?;
            let (file, path) = tmp.into_parts();
            let (id, _) = lysis_winfs::link_id(&file)?;
            self.staged
                .push(Some((dirs.iter().map(|s| (*s).to_owned()).collect(), path)));
            self.staged_ids.push(id);
            Ok((file, self.staged.len() - 1))
        }

        fn folder(&mut self, dirs: &[&str]) -> Result<()> {
            let owned: Vec<String> = dirs.iter().map(|s| (*s).to_owned()).collect();
            self.walk(&owned, true)?;
            Ok(())
        }

        fn made(&mut self, dirs: &[&str]) -> Result<Option<File>> {
            use std::os::windows::fs::MetadataExt;
            /// Enough to set its times, and no more.
            const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            let mut at = self.root.clone();
            at.extend(dirs);
            let Some(&id) = self.made_ids.get(&at) else {
                return Ok(None);
            };
            let owned: Vec<String> = dirs.iter().map(|s| (*s).to_owned()).collect();
            self.walk(&owned, false)?;
            let dir = open_folder(&at, FILE_WRITE_ATTRIBUTES)?;
            // A junction, or another folder, swapped in since create_dir
            // isn't this one.
            let meta = dir.metadata()?;
            let plain = meta.is_dir() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0;
            let same = lysis_winfs::file_id(&dir).is_ok_and(|got| got == id);
            Ok((plain && same).then_some(dir))
        }

        fn stage_hard_link(&mut self, dirs: &[&str], from: usize) -> Result<Option<usize>> {
            let Some((_, first)) = self.staged.get(from).and_then(Option::as_ref) else {
                return Err(Error::Usage("nothing staged in that slot".into()));
            };
            let first = first.to_path_buf();
            let id = self.staged_ids[from];
            let owned: Vec<String> = dirs.iter().map(|s| (*s).to_owned()).collect();
            let at = self.walk(&owned, true)?;
            let path = at.join(temp_name());
            if std::fs::hard_link(&first, &path).is_err() {
                return Ok(None);
            }
            // The name linked to must still be this extract's own file, as
            // it was made: not a link or another file swapped in for it.
            let same = lysis_winfs::link_id_of(&path).is_ok_and(|(got, _)| got == id);
            if !same {
                // The first name may be read-only already.
                clear_read_only(&path);
                let _ = fs::remove_file(&path);
                return Err(Error::Usage(format!(
                    "{} changed while it was extracted",
                    first.display()
                )));
            }
            self.staged.push(Some((owned, TempPath::from_path(path))));
            self.staged_ids.push(id);
            Ok(Some(self.staged.len() - 1))
        }

        fn commit(&mut self, slot: usize, name: &str, overwrite: bool) -> Result<()> {
            let Some((dirs, temp)) = self.staged.get_mut(slot).and_then(Option::take) else {
                return Err(Error::Usage("nothing staged in that slot".into()));
            };
            let target = self.walk(&dirs, false)?.join(name);
            let moved = if overwrite {
                // A read-only file, as an earlier extract may have left it,
                // can't be replaced until it isn't.
                clear_read_only(&target);
                temp.persist(&target)
            } else {
                temp.persist_noclobber(&target)
            };
            moved.map_err(|e| {
                if e.error.kind() == std::io::ErrorKind::AlreadyExists {
                    Error::Usage(format!(
                        "{} already exists (--overwrite replaces it)",
                        target.display()
                    ))
                } else {
                    Error::Io(e.error)
                }
            })
        }

        fn can_link(&mut self) -> Result<()> {
            // Windows may refuse every link, and links are made after the
            // files: try one first, so a refusal leaves nothing behind.
            let probe = self.root.join(temp_name());
            std::os::windows::fs::symlink_file("lysis-probe", &probe).map_err(|e| {
                Error::Usage(format!(
                    "{}: links can't be made here: {e} (Windows may need Developer Mode for them; --links skip extracts the rest)",
                    self.root.display()
                ))
            })?;
            fs::remove_file(&probe)?;
            Ok(())
        }

        fn link(
            &mut self,
            dirs: &[&str],
            name: &str,
            link: &LinkToMake<'_>,
            tally: &mut crate::restore::Tally,
        ) -> Result<Option<String>> {
            use std::os::windows::fs::{FileTypeExt, OpenOptionsExt};
            /// Lets `CreateFileW` open a folder, or a link to one.
            const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
            /// Opens the link itself, not what it points at.
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            /// Enough to set its times, and no more.
            const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
            let owned: Vec<String> = dirs.iter().map(|s| (*s).to_owned()).collect();
            let at = self.walk(&owned, true)?.join(name);
            if let Ok(meta) = fs::symlink_metadata(&at) {
                let kind = meta.file_type();
                if !link.overwrite {
                    return Err(Error::Usage(format!(
                        "{} already exists (--overwrite replaces it)",
                        at.display()
                    )));
                }
                // The link itself goes, never what it points at.
                if kind.is_symlink_dir() {
                    fs::remove_dir(&at)?;
                } else if meta.is_dir() {
                    return Err(Error::Usage(format!("{} is a folder", at.display())));
                } else {
                    fs::remove_file(&at)?;
                }
            }
            let target = link.target.replace('/', "\\");
            let made = if link.dir_link {
                std::os::windows::fs::symlink_dir(&target, &at)
            } else {
                std::os::windows::fs::symlink_file(&target, &at)
            };
            made.map_err(|e| {
                Error::Usage(format!(
                    "{}: the link can't be made: {e} (Windows may need Developer Mode for it; --links skip extracts the rest)",
                    at.display()
                ))
            })?;
            let w = &link.want;
            let sets = w.modified.is_some()
                || w.accessed.is_some()
                || w.created.is_some()
                || w.win_attributes.is_some();
            if sets {
                let file = fs::OpenOptions::new()
                    .access_mode(FILE_WRITE_ATTRIBUTES)
                    .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                    .open(&at)?;
                crate::restore::apply(&file, &link.want, tally)?;
            }
            Ok(None)
        }

        fn abandon(&mut self) {
            // A temp file given the archive's read-only attribute can't be
            // removed until it isn't.
            for (_, temp) in self.staged.iter().flatten() {
                clear_read_only(temp);
            }
            self.staged.clear();
            for made in std::mem::take(&mut self.made).into_iter().rev() {
                let _ = fs::remove_dir(made);
            }
        }
    }

    /// The folder at `path`, opened for `access` as itself, never through
    /// a link or junction at its last name.
    fn open_folder(path: &Path, access: u32) -> std::io::Result<File> {
        use std::os::windows::fs::OpenOptionsExt;
        /// Lets `CreateFileW` open a folder.
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        /// Opens a link or junction itself, not what it points at.
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        fs::OpenOptions::new()
            .access_mode(access)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
    }

    /// Take the read-only attribute off the file at `path`, if it is
    /// there and has it; the move or removal after says if that failed.
    fn clear_read_only(path: &Path) {
        if let Ok(meta) = fs::symlink_metadata(path)
            && meta.is_file()
            && meta.permissions().readonly()
        {
            let mut p = meta.permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            p.set_readonly(false);
            let _ = fs::set_permissions(path, p);
        }
    }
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
            w.add_reader(p, &mut &d[..], m.clone()).expect("add");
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

    #[cfg(unix)]
    #[test]
    fn an_unreadable_folder_is_named() {
        use std::os::unix::fs::PermissionsExt;
        let d = tree();
        let sub = d.path().join("in/sub");
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o000)).expect("chmod");
        let result = collect_in(d.path(), &[PathBuf::from("in")]);
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).expect("chmod");
        if rustix::process::geteuid().is_root() {
            return; // root reads it anyway
        }
        let e = result.expect_err("unreadable");
        assert!(
            matches!(e, Error::Io(_)) && e.to_string().contains("sub"),
            "{e}"
        );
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
    fn links_are_found_and_sockets_and_odd_names_skipped() {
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
        assert_eq!(found.links.len(), 1);
        let l = &found.links[0];
        assert_eq!(
            (l.archive_path.as_str(), l.target.as_str()),
            ("in/link", "a.txt")
        );
        assert!(l.folder.is_some(), "found in a walked folder");
        let why: Vec<_> = found.skipped.iter().map(|s| s.1.as_str()).collect();
        assert_eq!(why.len(), 2, "{why:?}");
        assert!(why.iter().any(|w| w.contains("regular")));
        assert!(why.iter().any(|w| w.contains("UTF-8")));
    }

    #[test]
    fn the_folders_on_the_way_are_picked_once_each() {
        let folder = |p: &str| FolderEntry {
            path: p.into(),
            modified: None,
            mode: Some(0o750),
            meta: None,
        };
        let file = |p: &str| FileEntry {
            path: p.into(),
            content: crate::format::Digest::of(crate::HashAlgorithm::Sha2_256, b"x"),
            modified: None,
            mode: None,
            meta: None,
            link_group: None,
        };
        let all = [folder("a"), folder("a/b"), folder("x"), folder("z")];
        let picked_a = |p: &str| under(p, "a/b/f");
        let opts = |renames: &[(&str, &str)]| ExtractOptions {
            renames: renames
                .iter()
                .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
                .collect(),
            ..ExtractOptions::default()
        };
        let names = |out: &[(FolderEntry, String)]| -> Vec<String> {
            out.iter()
                .map(|(f, to)| format!("{}>{to}", f.path))
                .collect()
        };
        // a/b/f picked: a and a/b are on its way.
        let mut out = Vec::new();
        let entries = [(file("a/b/f"), "a/b/f".to_owned())];
        on_the_way(&all, &entries, &[], &[], &picked_a, &opts(&[]), &mut out);
        assert_eq!(names(&out), ["a>a", "a/b>a/b"]);
        // Moved with its folder, a lands where the rename puts it; a/b,
        // with nothing landing under it, is left out.
        let mut out = Vec::new();
        let moved = [(file("a/b/f"), "y/f".to_owned())];
        on_the_way(
            &all,
            &moved,
            &[],
            &[],
            &picked_a,
            &opts(&[("a", "y")]),
            &mut out,
        );
        assert_eq!(names(&out), ["a>y"]);
        // The file renamed out from under both: neither is kept.
        let mut out = Vec::new();
        let away = [(file("a/b/f"), "q".to_owned())];
        on_the_way(
            &all,
            &away,
            &[],
            &[],
            &picked_a,
            &opts(&[("a/b/f", "q")]),
            &mut out,
        );
        assert!(out.is_empty(), "{:?}", names(&out));
        // x picked and renamed to a: the unpicked a isn't laid over it.
        let picked_x = |p: &str| under(p, "x");
        let mut out = Vec::new();
        let xs = [(folder("x"), "a".to_owned())];
        let files = [(file("x/2"), "a/2".to_owned())];
        on_the_way(
            &all,
            &files,
            &xs,
            &[],
            &picked_x,
            &opts(&[("x", "a")]),
            &mut out,
        );
        assert!(out.is_empty(), "{:?}", names(&out));
        // A rename that fails leaves the folder out rather than the run.
        let mut out = Vec::new();
        let bad = opts(&[("a", "p"), ("a/b", "q")]);
        let landed = [(file("a/b/f"), "p/b/f".to_owned())];
        on_the_way(&all, &landed, &[], &[], &picked_a, &bad, &mut out);
        assert_eq!(names(&out), ["a>p"]);
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_swapped_after_it_was_made_is_not_taken_for_it() {
        let d = tempfile::tempdir().expect("dir");
        let mut place = imp::Place::open(d.path()).expect("place");
        place.folder(&["a"]).expect("a");
        place.folder(&["b"]).expect("b");
        assert!(place.made(&["a"]).expect("a").is_some());
        assert!(place.made(&["c"]).expect("c").is_none(), "never made");
        // Another of the extract's own folders moved onto a's name.
        fs::rename(d.path().join("a"), d.path().join("old-a")).expect("move a");
        fs::rename(d.path().join("b"), d.path().join("a")).expect("b onto a");
        assert!(place.made(&["a"]).expect("a").is_none(), "b isn't a");
        // A link in its place is refused outright.
        fs::rename(d.path().join("a"), d.path().join("b")).expect("b back");
        std::os::unix::fs::symlink("old-a", d.path().join("a")).expect("link");
        assert!(place.made(&["a"]).is_err());
        // An existing folder isn't the extract's own.
        fs::create_dir(d.path().join("mine")).expect("mine");
        place.folder(&["mine"]).expect("mine");
        assert!(place.made(&["mine"]).expect("mine").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_files_metadata_is_held_to_the_file_it_was_read_from() {
        let d = tempfile::tempdir().expect("dir");
        let a = d.path().join("a");
        let b = d.path().join("b");
        fs::write(&a, "a").expect("a");
        fs::write(&b, "bb").expect("b");
        let meta_a = meta_at(&a, &fs::symlink_metadata(&a).expect("a"));
        let meta_b = meta_at(&b, &fs::symlink_metadata(&b).expect("b"));
        assert_ne!(meta_a.identity, None);
        let mut w = ArchiveWriter::create(Cursor::new(Vec::new()), fast()).expect("create");
        w.add_file("a.txt", &a, meta_a).expect("its own metadata");
        let e = w.add_file("b.txt", &a, meta_b).expect_err("another's");
        assert!(
            e.to_string()
                .contains("was replaced after its metadata was read"),
            "{e}"
        );
        // A file that can't be opened is read by path, as before.
        let gone = d.path().join("gone");
        assert!(open_no_follow(&gone).is_none());
        let l = d.path().join("l");
        std::os::unix::fs::symlink("a", &l).expect("link");
        assert!(open_no_follow(&l).is_none(), "never through a link");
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
                    ..FileMeta::default()
                },
            ),
            ("in/sub/b.bin", b"beta", FileMeta::default()),
        ]);
        let out = tempfile::tempdir().expect("out");
        let dest = out.path().join("new");
        let report = reader(bytes.clone())
            .extract_to(&dest, &ExtractOptions::default())
            .expect("extract");
        assert_eq!(
            report,
            ExtractReport {
                files: 2,
                folders: 0,
                links: 0,
                bytes: 9,
                notes: vec![],
            }
        );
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

    /// A place where no hard link can be made.
    struct NoLinks(imp::Place);

    impl Staging for NoLinks {
        fn stage(&mut self, dirs: &[&str]) -> Result<(fs::File, usize)> {
            self.0.stage(dirs)
        }
        fn folder(&mut self, dirs: &[&str]) -> Result<()> {
            self.0.folder(dirs)
        }
        fn made(&mut self, dirs: &[&str]) -> Result<Option<fs::File>> {
            self.0.made(dirs)
        }
        fn stage_hard_link(&mut self, _: &[&str], _: usize) -> Result<Option<usize>> {
            Ok(None)
        }
        fn commit(&mut self, slot: usize, name: &str, overwrite: bool) -> Result<()> {
            self.0.commit(slot, name, overwrite)
        }
        fn can_link(&mut self) -> Result<()> {
            self.0.can_link()
        }
        fn link(
            &mut self,
            dirs: &[&str],
            name: &str,
            link: &LinkToMake<'_>,
            tally: &mut crate::restore::Tally,
        ) -> Result<Option<String>> {
            self.0.link(dirs, name, link, tally)
        }
        fn abandon(&mut self) {
            self.0.abandon();
        }
    }

    /// Whether a change written through `a` shows in `b`.
    fn one_file(a: &Path, b: &Path) -> bool {
        let mut f = fs::OpenOptions::new().append(true).open(a).expect("open");
        f.write_all(b"!").expect("write");
        fs::read(a).expect("a") == fs::read(b).expect("b")
    }

    #[test]
    fn names_of_one_file_come_back_as_one_file_or_as_copies() {
        let linked = FileMeta {
            hard_link: Some(7),
            ..FileMeta::default()
        };
        let bytes = archive(&[
            ("in/a.txt", b"alpha", linked.clone()),
            ("in/sub/b.txt", b"alpha", linked),
        ]);
        let (a, b) = ("in/a.txt", "in/sub/b.txt");
        let out = tempfile::tempdir().expect("out");
        let report = reader(bytes.clone())
            .extract_to(out.path(), &ExtractOptions::default())
            .expect("extract");
        assert_eq!((report.files, report.bytes), (2, 5));
        assert!(report.notes.is_empty(), "{:?}", report.notes);
        assert!(one_file(&out.path().join(a), &out.path().join(b)));
        // Where no link can be made, a copy, counted in a note.
        let out = tempfile::tempdir().expect("out");
        let mut place = NoLinks(imp::Place::open(out.path()).expect("place"));
        let report = extract_to(
            &mut reader(bytes.clone()),
            &mut place,
            out.path(),
            &ExtractOptions::default(),
        )
        .expect("extract");
        assert_eq!((report.files, report.bytes), (2, 10));
        assert_eq!(
            report.notes,
            ["1 hard link couldn't be made here, so it is a copy"]
        );
        assert!(!one_file(&out.path().join(a), &out.path().join(b)));
        // Copies asked for: no note.
        let out = tempfile::tempdir().expect("out");
        let opts = ExtractOptions {
            copy_hard_links: true,
            ..ExtractOptions::default()
        };
        let report = reader(bytes)
            .extract_to(out.path(), &opts)
            .expect("extract");
        assert!(report.notes.is_empty(), "{:?}", report.notes);
        assert!(!one_file(&out.path().join(a), &out.path().join(b)));
    }

    #[test]
    fn a_mark_of_the_web_names_its_zone() {
        assert_eq!(zone_of(b"[ZoneTransfer]\r\nZoneId=3\r\n"), Some(3));
        assert_eq!(zone_of(b"[zonetransfer]\nzoneid = 04\nHostUrl=x"), Some(4));
        assert_eq!(zone_of(&mark_for(2)), Some(2));
        // Anything Windows could read as another zone names none.
        for odd in [
            &b"[ZoneTransfer]\nZoneId=three"[..],
            b"nothing",
            b"ZoneId=4\n[ZoneTransfer]\nZoneId=4",
            b"[Other]\nZoneId=4\n[ZoneTransfer]\nZoneId=0",
            b"[Other]\nZoneId=4",
            b"[ZoneTransfer]\nZoneId=0abc\nZoneId=4",
            b"[ZoneTransfer]\nZoneId=4\nZoneId=4",
            b"[ZoneTransfer]\nZoneId=-1",
            b"[ZoneTransfer]\nZoneId=+4",
            b"[ZoneTransfer]\nZoneId=5",
            b"[ZoneTransfer]\nZoneId=4294967295",
            b"[ZoneTransfer]\nZoneId=",
            b"[ZoneTransfer]\nZoneId=3\n[ZoneTransfer]",
            b"[ZoneTransfer]\nZoneId=3\x00",
            "[ZoneTransfer]\nZoneId=3\u{e9}".as_bytes(),
            b"\xff\xfe[\x00Z\x00\nZoneId=4",
        ] {
            assert_eq!(zone_of(odd), None, "{}", String::from_utf8_lossy(odd));
        }
        assert_eq!(mark_of_the_web(Path::new("/nonexistent")), None);
        let unmarked = tempfile::NamedTempFile::new().expect("temp");
        assert_eq!(mark_of_the_web(unmarked.path()), None);
        let internet = mark_for(3);
        assert_eq!(&*mark_to_write(&internet, Some(4)), &mark_for(4)[..]);
        assert_eq!(&*mark_to_write(&internet, Some(3)), &internet[..]);
        assert_eq!(&*mark_to_write(&internet, Some(1)), &internet[..]);
        assert_eq!(&*mark_to_write(&internet, None), &internet[..]);
        // An archive mark with no zone counts as the internet's.
        assert_eq!(&*mark_to_write(b"odd", Some(3)), b"odd");
        assert_eq!(&*mark_to_write(b"odd", Some(4)), &mark_for(4)[..]);
    }

    #[cfg(not(windows))]
    #[test]
    fn streams_this_system_cant_hold_are_counted() {
        let mut w = ArchiveWriter::create(Cursor::new(Vec::new()), fast()).expect("create");
        w.add_reader_with_streams(
            "a.txt",
            &mut &b"main"[..],
            &mut [
                ("notes", &mut &b"side"[..]),
                (ZONE_IDENTIFIER, &mut &b"[ZoneTransfer]\nZoneId=4"[..]),
            ],
            FileMeta::default(),
        )
        .expect("add");
        w.add_reader("b.txt", &mut &b"plain"[..], FileMeta::default())
            .expect("add");
        // A recorded mark too big to be one is read as naming no zone.
        let big = vec![b' '; usize::try_from(MOST_MARK + 1).expect("size")];
        w.add_reader_with_streams(
            "c.txt",
            &mut &b"main"[..],
            &mut [(ZONE_IDENTIFIER, &mut &big[..])],
            FileMeta::default(),
        )
        .expect("add");
        let bytes = w.finish().expect("finish").0.into_inner();
        let extract = |opts: &ExtractOptions| {
            let out = tempfile::tempdir().expect("out");
            reader(bytes.clone())
                .extract_to(out.path(), opts)
                .expect("extract")
                .notes
        };
        assert_eq!(
            extract(&ExtractOptions::default()),
            ["3 alternate data streams were left off: this system can't hold them"]
        );
        // With a mark on the archive, the recorded mark never goes on as it
        // is: only the other stream is counted.
        let marked = |zone: &str| ExtractOptions {
            mark_of_the_web: Some(format!("[ZoneTransfer]\nZoneId={zone}").into_bytes()),
            ..ExtractOptions::default()
        };
        for zone in ["3", "none", "5"] {
            assert_eq!(
                extract(&marked(zone)),
                ["1 alternate data stream was left off: this system can't hold one"]
            );
        }
        let none = ExtractOptions {
            restore: crate::restore::Restore {
                streams: false,
                ..crate::restore::Restore::default()
            },
            ..ExtractOptions::default()
        };
        assert_eq!(extract(&none), Vec::<String>::new());
        // Dropping addresses makes every recorded mark one this extract
        // makes, with or without a mark on the archive.
        let dropping = |mark: Option<Vec<u8>>| ExtractOptions {
            mark_of_the_web: mark,
            drop_mark_addresses: true,
            ..ExtractOptions::default()
        };
        assert_eq!(
            extract(&dropping(None)),
            ["3 alternate data streams were left off: this system can't hold them"]
        );
        assert_eq!(
            extract(&dropping(Some(mark_for(3)))),
            ["1 alternate data stream was left off: this system can't hold one"]
        );
        let big = vec![b' '; usize::try_from(MOST_MARK + 1).expect("size")];
        assert_eq!(plain_mark(&mut &big[..]).expect("read"), mark_for(4));
        assert_eq!(
            plain_mark(&mut &b"[ZoneTransfer]\r\nZoneId=4\r\nHostUrl=x\r\n"[..]).expect("read"),
            mark_for(4)
        );
        assert!(is_mark_name("zone.identifier"));
        assert!(!is_mark_name("Zone.Identifier2"));
        assert!(open_stream(&fs::File::open("/").expect("root"), "s").is_err());
        assert!(open_folder_for_streams(Path::new("/")).is_err());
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
            ..ExtractOptions::default()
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
            ..ExtractOptions::default()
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
            ..ExtractOptions::default()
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
            ..ExtractOptions::default()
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
            ..ExtractOptions::default()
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
    fn paths_that_land_on_one_file_are_refused() {
        collisions(&["a", "ab", "a.b"], &[], false).expect("distinct");
        let e = collisions(&["a", "a/b"], &[], false).expect_err("folder");
        assert!(e.to_string().contains("under it"), "{e}");
        collisions(&["README", "readme"], &[], false).expect("case kept apart");
        let e = collisions(&["README", "readme"], &[], true).expect_err("case");
        assert!(e.to_string().contains("same file"), "{e}");
        assert!(collisions(&["Dir/x", "dir"], &[], true).is_err());
        collisions(&["Dir/x", "dir"], &[], false).expect("case kept apart");
    }

    #[test]
    fn extracting_under_another_name_checks_each_name() {
        let bytes = archive(&[
            ("in/a.txt", b"alpha", FileMeta::default()),
            ("in/sub/b.txt", b"bravo", FileMeta::default()),
        ]);
        let out = tempfile::tempdir().expect("out");
        let with = |renames: &[(&str, &str)]| ExtractOptions {
            renames: renames
                .iter()
                .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
                .collect(),
            ..ExtractOptions::default()
        };
        let err = |renames: &[(&str, &str)]| {
            reader(bytes.clone())
                .extract_to(out.path(), &with(renames))
                .expect_err("refused")
                .to_string()
        };
        assert!(err(&[("in/a.txt", "../x")]).contains("--as in/a.txt=../x"));
        assert!(err(&[("in/nope", "x")]).contains("isn't in the archive"));
        let e = err(&[("in", "x"), ("in/sub", "y")]);
        assert!(e.contains("renamed both"), "{e}");
        assert!(err(&[("in/a.txt", "in/sub/b.txt")]).contains("same file"));
        assert_eq!(fs::read_dir(out.path()).expect("ls").count(), 0);
        let r = reader(bytes)
            .extract_to(out.path(), &with(&[("in/sub", "moved")]))
            .expect("extract");
        assert_eq!(r.files, 2);
        assert_eq!(
            fs::read(out.path().join("moved/b.txt")).expect("b"),
            b"bravo"
        );
        assert_eq!(fs::read(out.path().join("in/a.txt")).expect("a"), b"alpha");
    }

    #[test]
    fn a_file_and_a_folder_of_one_name_are_refused() {
        // The writer refuses them, and so does opening an archive; extract
        // checks again, also for names that fold to one another.
        let mut w = ArchiveWriter::create(Cursor::new(Vec::new()), fast()).expect("create");
        w.add_reader("a", &mut &b"file"[..], FileMeta::default())
            .expect("add");
        let e = w
            .add_reader("a/b", &mut &b"under it"[..], FileMeta::default())
            .expect_err("collide");
        assert!(e.to_string().contains("under it"), "{e}");
        let e = collisions(&["a", "a/b"], &[], false).expect_err("collide");
        assert!(e.to_string().contains("under it"), "{e}");
        let e = collisions(&["A", "a/b"], &[], true).expect_err("collide");
        assert!(e.to_string().contains("under it"), "{e}");
        collisions(&["a", "ab/c"], &[], false).expect("no collision");
    }

    #[test]
    fn a_damaged_later_file_leaves_no_earlier_file_or_folder() {
        let data = vec![9u8; 5000];
        let mut bytes = archive(&[
            ("x/first", b"fine", FileMeta::default()),
            ("y/z/second", &data, FileMeta::default()),
        ]);
        let mut c =
            crate::container::ContainerReader::open(Cursor::new(bytes.clone())).expect("open");
        let big = c
            .manifest()
            .blobs
            .iter()
            .map(|b| b.key.clone())
            .collect::<Vec<_>>();
        let infos: Vec<_> = big.iter().map(|k| c.blob_info(k).expect("info")).collect();
        let at = infos
            .iter()
            .find(|i| i.decoded_size == 5000)
            .map(|i| usize::try_from(i.payload_offset).expect("small"))
            .expect("the big blob");
        bytes[at] ^= 0x55;
        let out = tempfile::tempdir().expect("out");
        fs::create_dir(out.path().join("y")).expect("an existing folder stays");
        assert!(
            reader(bytes)
                .extract_to(out.path(), &ExtractOptions::default())
                .is_err()
        );
        let left: Vec<_> = fs::read_dir(out.path())
            .expect("ls")
            .map(|e| e.expect("e").file_name())
            .collect();
        assert_eq!(left, ["y"], "only the folder that was already there");
        assert_eq!(fs::read_dir(out.path().join("y")).expect("ls").count(), 0);
    }

    #[test]
    fn all_nine_permission_bits_come_back_and_set_id_only_when_asked() {
        let out = tempfile::tempdir().expect("out");
        let (uid, gid) = owner_of_dir(out.path());
        let me = |id: u64| {
            Some(Principal {
                id: Some(id),
                name: None,
            })
        };
        let bytes = archive(&[
            (
                "w",
                b"x",
                FileMeta {
                    mode: Some(0o6777),
                    owner: me(uid),
                    group: me(gid),
                    ..FileMeta::default()
                },
            ),
            (
                "n",
                b"y",
                FileMeta {
                    mode: Some(0o6777),
                    ..FileMeta::default()
                },
            ),
        ]);
        reader(bytes.clone())
            .extract_to(out.path(), &ExtractOptions::default())
            .expect("extract");
        let kept = tempfile::tempdir().expect("kept");
        let setid = ExtractOptions {
            restore: crate::restore::Restore {
                setid: true,
                same_permissions: true,
                ..crate::restore::Restore::default()
            },
            ..ExtractOptions::default()
        };
        let report = reader(bytes)
            .extract_to(kept.path(), &setid)
            .expect("extract");
        #[cfg(not(unix))]
        drop(report);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |d: &Path, f: &str| {
                fs::metadata(d.join(f)).expect("m").permissions().mode() & 0o7777
            };
            assert_eq!(mode(out.path(), "w"), 0o755, "the umask applies");
            assert_eq!(
                mode(kept.path(), "w"),
                0o6777,
                "its owner is the recorded one"
            );
            assert_eq!(mode(kept.path(), "n"), 0o777, "no owner is recorded");
            assert_eq!(
                report.notes,
                [
                    "the set-id bits of 1 entry were left off, as its owner or group isn't the recorded one"
                ]
            );
        }
    }

    /// The uid and gid of `dir`, which this process made.
    #[cfg(unix)]
    fn owner_of_dir(dir: &Path) -> (u64, u64) {
        use std::os::unix::fs::MetadataExt;
        let m = fs::metadata(dir).expect("meta");
        (m.uid().into(), m.gid().into())
    }

    #[cfg(not(unix))]
    fn owner_of_dir(_dir: &Path) -> (u64, u64) {
        (1, 1)
    }

    #[cfg(unix)]
    #[test]
    fn staging_never_follows_a_link_planted_after_the_check() {
        let out = tempfile::tempdir().expect("out");
        let elsewhere = tempfile::tempdir().expect("elsewhere");
        let mut place = imp::Place::open(out.path()).expect("open");
        std::os::unix::fs::symlink(elsewhere.path(), out.path().join("z")).expect("link");
        let e = place.stage(&["z"]).expect_err("link");
        assert!(e.to_string().contains("symbolic link"), "{e}");
        fs::write(out.path().join("f"), b"file").expect("file");
        let e = place.stage(&["f", "g"]).expect_err("file");
        assert!(e.to_string().contains("is a file"), "{e}");
        let (_, slot) = place.stage(&["new", "deeper"]).expect("stage");
        fs::write(out.path().join("new/deeper/name"), b"raced").expect("race");
        let e = place.commit(slot, "name", false).expect_err("exists");
        assert!(e.to_string().contains("already exists"), "{e}");
        assert_eq!(
            fs::read_dir(out.path().join("new/deeper"))
                .expect("ls")
                .count(),
            1,
            "the temp file is gone"
        );
        assert!(
            place.commit(slot, "name", false).is_err(),
            "a slot is used once"
        );
        let (_, slot) = place.stage(&["new", "deeper"]).expect("stage");
        place.commit(slot, "name", true).expect("overwrite");
        let (_, _) = place.stage(&["made", "here"]).expect("stage");
        place.abandon();
        assert!(
            !out.path().join("made").exists(),
            "folders it made are removed"
        );
        assert!(
            out.path().join("new/deeper/name").exists(),
            "committed files stay"
        );
        assert!(elsewhere.path().read_dir().expect("ls").next().is_none());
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

    #[test]
    fn collect_keeps_every_folder() {
        let d = tree();
        fs::create_dir_all(d.path().join("in/empty")).expect("empty");
        fs::create_dir_all(d.path().join("in/deep/er")).expect("deep");
        fs::create_dir_all(d.path().join("in/e\u{301}")).expect("nfd");
        #[cfg(unix)]
        {
            fs::create_dir_all(d.path().join("in/only-a-link")).expect("link folder");
            std::os::unix::fs::symlink("../a.txt", d.path().join("in/only-a-link/l"))
                .expect("link");
        }
        let found = collect_in(d.path(), &[PathBuf::from("in/empty"), PathBuf::from("in")])
            .expect("collect");
        let names: Vec<_> = found
            .folders
            .iter()
            .map(|f| f.archive_path.as_str())
            .collect();
        // Every folder, empty or not, once each.
        let mut want = vec!["in", "in/deep", "in/deep/er", "in/empty"];
        if cfg!(unix) {
            want.push("in/only-a-link");
        }
        want.push("in/sub");
        assert_eq!(names, want);
        assert!(found.folders[0].meta.modified.is_some());
        assert!(
            found.skipped.iter().any(|(_, why)| why.contains("NFC")),
            "{:?}",
            found.skipped
        );
        // An empty folder given as "." has no name of its own to keep.
        let none = collect_in(&d.path().join("in/empty"), &[PathBuf::from(".")]).expect("dot");
        assert!(none.folders.is_empty() && none.files.is_empty());
    }

    fn before_1970() -> FileMeta {
        FileMeta {
            modified: Some(UNIX_EPOCH - Duration::from_secs(1)),
            mode: None,
            ..FileMeta::default()
        }
    }

    fn with_folder(meta: FileMeta) -> Vec<u8> {
        let mut w = ArchiveWriter::create(Cursor::new(Vec::new()), fast()).expect("create");
        w.add_reader("a.txt", &mut &b"alpha"[..], FileMeta::default())
            .expect("a");
        w.add_folder("in/e", meta).expect("folder");
        assert!(
            !w.keep_folder("in/e", FileMeta::default())
                .expect("in/e has an entry")
        );
        let e = w.add_folder("x", before_1970()).expect_err("before 1970");
        assert!(e.to_string().contains("modification time of \"x\""), "{e}");
        let e = w.keep_folder("x", before_1970()).expect_err("before 1970");
        assert!(e.to_string().contains("modification time"), "{e}");
        w.finish().expect("finish").0.into_inner()
    }

    /// Set a folder's time, through a handle that may.
    fn touch(dir: &Path, t: std::time::SystemTime) {
        #[cfg(windows)]
        let f = {
            use std::os::windows::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .access_mode(0x0100)
                .custom_flags(0x0200_0000)
                .open(dir)
                .expect("open")
        };
        #[cfg(not(windows))]
        let f = fs::File::open(dir).expect("open");
        f.set_modified(t).expect("touch");
    }

    #[test]
    fn extract_makes_folders_with_their_time_and_mode() {
        let when = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let bytes = with_folder(FileMeta {
            modified: Some(when),
            mode: Some(0o4771),
            ..FileMeta::default()
        });
        assert_eq!(reader(bytes.clone()).folders().len(), 1);
        let out = tempfile::tempdir().expect("out");
        let report = reader(bytes.clone())
            .extract_to(out.path(), &ExtractOptions::default())
            .expect("extract");
        assert_eq!(report.folders, 1);
        let e = out.path().join("in/e");
        assert!(e.is_dir());
        assert_eq!(fs::read_dir(&e).expect("ls").count(), 0);
        assert_eq!(fs::metadata(&e).expect("meta").modified().expect("t"), when);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&e).expect("meta").permissions().mode() & 0o7777;
            assert_eq!(mode, 0o751, "setuid and the umask's bits are dropped");
        }
        // A folder already there is fine, and keeps its own time.
        let opts = ExtractOptions {
            overwrite: true,
            ..ExtractOptions::default()
        };
        let later = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        touch(&e, later);
        let report = reader(bytes.clone())
            .extract_to(out.path(), &opts)
            .expect("again");
        assert_eq!(report.folders, 1);
        assert_eq!(
            fs::metadata(&e).expect("meta").modified().expect("t"),
            later
        );
        // Selected by path, and moved by --as.
        let other = tempfile::tempdir().expect("other");
        let opts = ExtractOptions {
            paths: vec!["in/".into()],
            renames: vec![("in/e".into(), "x/y".into())],
            ..ExtractOptions::default()
        };
        let report = reader(bytes.clone())
            .extract_to(other.path(), &opts)
            .expect("selected");
        assert_eq!((report.files, report.folders), (0, 1));
        assert!(other.path().join("x/y").is_dir());
        let opts = ExtractOptions {
            renames: vec![("in".into(), "a.txt".into())],
            ..ExtractOptions::default()
        };
        let e = reader(bytes)
            .extract_to(other.path(), &opts)
            .expect_err("same name");
        assert!(e.to_string().contains("a.txt"), "{e}");
    }

    #[test]
    fn an_empty_folder_needs_room_on_disk() {
        let bytes = with_folder(FileMeta::default());
        let out = tempfile::tempdir().expect("out");
        fs::create_dir_all(out.path().join("in")).expect("in");
        fs::write(out.path().join("in/e"), b"a file").expect("file");
        let e = reader(bytes.clone())
            .extract_to(out.path(), &ExtractOptions::default())
            .expect_err("in the way");
        assert!(e.to_string().contains("is a file, where"), "{e}");
        assert!(!out.path().join("a.txt").exists(), "checked before writing");
        #[cfg(unix)]
        {
            let link = tempfile::tempdir().expect("link");
            let elsewhere = tempfile::tempdir().expect("elsewhere");
            std::os::unix::fs::symlink(elsewhere.path(), link.path().join("in")).expect("ln");
            let e = reader(bytes.clone())
                .extract_to(link.path(), &ExtractOptions::default())
                .expect_err("link");
            assert!(e.to_string().contains("symbolic link"), "{e}");
            assert!(!elsewhere.path().join("e").exists());
        }
        let d = tempfile::tempdir().expect("d");
        let e = folder_destination(d.path(), "in/aux", true).expect_err("refused");
        assert!(e.to_string().contains("Windows"), "{e}");
        folder_destination(d.path(), "in/aux", false).expect("fine elsewhere");
        let opts = ExtractOptions {
            paths: vec!["nope".into()],
            ..ExtractOptions::default()
        };
        let e = reader(bytes)
            .extract_to(d.path(), &opts)
            .expect_err("not there");
        assert!(e.to_string().contains("isn't in the archive"), "{e}");
    }

    fn with_links(links: &[(&str, &str)], meta: FileMeta) -> Vec<u8> {
        let mut w = ArchiveWriter::create(Cursor::new(Vec::new()), fast()).expect("create");
        w.add_reader("in/a.txt", &mut &b"alpha"[..], FileMeta::default())
            .expect("a");
        for (p, t) in links {
            w.add_link(p, t, meta.clone()).expect("link");
        }
        let e = w
            .add_link("x", "a.txt", before_1970())
            .expect_err("before 1970");
        assert!(e.to_string().contains("modification time"), "{e}");
        w.finish().expect("finish").0.into_inner()
    }

    #[cfg(unix)]
    #[test]
    fn a_links_owner_is_set_only_where_no_one_else_can_swap_it() {
        use std::os::unix::fs::PermissionsExt;
        let out = tempfile::tempdir().expect("out");
        let (uid, gid) = owner_of_dir(out.path());
        let me = |id| {
            Some(Principal {
                id: Some(id),
                name: None,
            })
        };
        let when = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let bytes = with_links(
            &[("in/l", "a.txt")],
            FileMeta {
                accessed: Some(when),
                owner: me(uid),
                group: me(gid),
                ..FileMeta::default()
            },
        );
        let opts = ExtractOptions {
            restore: crate::restore::Restore {
                owner: Some(crate::restore::OwnerBy::Id),
                ..crate::restore::Restore::default()
            },
            ..ExtractOptions::default()
        };
        let report = reader(bytes.clone())
            .extract_to(out.path(), &opts)
            .expect("private");
        assert_eq!(report.notes, Vec::<String>::new());
        let shared = tempfile::tempdir().expect("shared");
        fs::create_dir(shared.path().join("in")).expect("in");
        fs::set_permissions(shared.path().join("in"), fs::Permissions::from_mode(0o777))
            .expect("chmod");
        let report = reader(bytes)
            .extract_to(shared.path(), &opts)
            .expect("shared");
        assert_eq!(report.notes.len(), 1, "{:?}", report.notes);
        assert!(
            report.notes[0].contains("other users can write in"),
            "{:?}",
            report.notes
        );
        let l = fs::symlink_metadata(shared.path().join("in/l")).expect("link");
        assert_eq!(l.accessed().expect("t"), when, "its times are still set");
    }

    #[cfg(unix)]
    #[test]
    fn extract_makes_links_after_the_files() {
        let when = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let bytes = with_links(
            &[("in/l", "a.txt"), ("top", "in"), ("in/up", "../top/a.txt")],
            FileMeta {
                modified: Some(when),
                mode: None,
                ..FileMeta::default()
            },
        );
        assert_eq!(reader(bytes.clone()).links().len(), 3);
        let out = tempfile::tempdir().expect("out");
        let report = reader(bytes.clone())
            .extract_to(out.path(), &ExtractOptions::default())
            .expect("extract");
        assert_eq!((report.files, report.links), (1, 3));
        let l = out.path().join("in/l");
        assert_eq!(fs::read_link(&l).expect("link"), Path::new("a.txt"));
        assert_eq!(
            fs::read(out.path().join("in/up")).expect("through"),
            b"alpha"
        );
        assert_eq!(
            fs::symlink_metadata(&l)
                .expect("meta")
                .modified()
                .expect("t"),
            when
        );
        // A link there is replaced only with --overwrite, and never written
        // through.
        let e = reader(bytes.clone())
            .extract_to(out.path(), &ExtractOptions::default())
            .expect_err("there");
        assert!(e.to_string().contains("already exists"), "{e}");
        fs::remove_file(&l).expect("rm");
        std::os::unix::fs::symlink("../elsewhere", &l).expect("planted");
        let opts = ExtractOptions {
            overwrite: true,
            ..ExtractOptions::default()
        };
        let report = reader(bytes.clone())
            .extract_to(out.path(), &opts)
            .expect("again");
        assert_eq!(report.links, 3);
        assert_eq!(fs::read_link(&l).expect("link"), Path::new("a.txt"));
        // Left out on request.
        let other = tempfile::tempdir().expect("other");
        let opts = ExtractOptions {
            skip_links: true,
            ..ExtractOptions::default()
        };
        let report = reader(bytes.clone())
            .extract_to(other.path(), &opts)
            .expect("no links");
        assert_eq!((report.files, report.links), (1, 0));
        assert!(fs::symlink_metadata(other.path().join("top")).is_err());
        // A folder where a link goes is refused before anything is written.
        let third = tempfile::tempdir().expect("third");
        fs::create_dir_all(third.path().join("top")).expect("dir");
        let e = reader(bytes)
            .extract_to(third.path(), &ExtractOptions::default())
            .expect_err("folder");
        assert!(e.to_string().contains("is a folder"), "{e}");
        assert!(!third.path().join("in/a.txt").exists());
    }

    #[test]
    fn a_rename_that_makes_a_link_lead_out_refuses_the_extract() {
        let bytes = with_links(&[("d/l", "../in/a.txt")], FileMeta::default());
        let out = tempfile::tempdir().expect("out");
        let opts = ExtractOptions {
            renames: vec![("d/l".into(), "l".into())],
            ..ExtractOptions::default()
        };
        let e = reader(bytes.clone())
            .extract_to(out.path(), &opts)
            .expect_err("out");
        assert!(e.to_string().contains("outside the archive"), "{e}");
        assert!(!out.path().join("in/a.txt").exists(), "nothing written");
        // Moved deeper, it still leads inside.
        let opts = ExtractOptions {
            renames: vec![("d".into(), "e/d".into())],
            paths: vec!["d".into()],
            ..ExtractOptions::default()
        };
        let report = reader(bytes).extract_to(out.path(), &opts).expect("inside");
        assert_eq!(report.links, 1);
    }

    #[test]
    fn link_kinds_say_which_links_lead_to_folders() {
        let l = |p: &str, t: &str| {
            (
                LinkEntry {
                    meta: None,
                    path: p.into(),
                    target: t.into(),
                    modified: None,
                },
                p.to_owned(),
            )
        };
        let dir = tempfile::tempdir().expect("dir");
        let links = [
            l("a", "d"),
            l("b", "d/f"),
            l("c", "."),
            l("e", "nothing"),
            l("g", "k"),
        ];
        let kinds = link_kinds(dir.path(), &links, &["d/f"], &["k"], 40, false).expect("kinds");
        assert_eq!(kinds, [true, false, true, false, true]);
        let e = link_kinds(dir.path(), &[l("w", "aux/x")], &[], &[], 40, true).expect_err("device");
        assert!(e.to_string().contains("Windows doesn't allow"), "{e}");
        link_kinds(dir.path(), &[l("w", "../w2")], &[], &[], 40, true).expect_err("out");
        let e = link_kinds(dir.path(), &[l("x", "x")], &[], &[], 40, false).expect_err("loop");
        assert!(e.to_string().contains("more than 40 links"), "{e}");
    }

    #[cfg(unix)]
    #[test]
    fn a_link_already_on_disk_past_the_extract_refuses_it() {
        let dir = tempfile::tempdir().expect("dir");
        std::fs::create_dir_all(dir.path().join("p/q")).expect("mkdir");
        std::fs::write(dir.path().join("p/f"), "f").expect("file");
        std::os::unix::fs::symlink("../..", dir.path().join("p/q/up")).expect("link");
        let l = |p: &str, t: &str| {
            (
                LinkEntry {
                    meta: None,
                    path: p.into(),
                    target: t.into(),
                    modified: None,
                },
                p.to_owned(),
            )
        };
        let e = link_kinds(dir.path(), &[l("x", "p/q/up/y")], &[], &[], 40, false)
            .expect_err("through a link on disk");
        assert!(
            e.to_string().contains("a link the archive doesn't hold"),
            "{e}"
        );
        // A folder, a file and a name that isn't there are fine.
        link_kinds(dir.path(), &[l("x", "p/q/z/y")], &[], &[], 40, false).expect("not there");
        link_kinds(dir.path(), &[l("x", "p/f/y")], &[], &[], 40, false).expect("a file");
    }
}
