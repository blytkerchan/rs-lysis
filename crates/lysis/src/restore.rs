//! Setting an extracted entry's times, owner, mode and Windows attributes
//! back from what the archive recorded: `restore-metadata`.

use std::fs;
use std::time::SystemTime;

use crate::error::Result;
use crate::format::{EntryMetadata, Principal, Time};
use crate::names::Names;

/// The permission bits extract sets by default: all nine, as `tar` does
/// (Ronald, 2026-12-31: "All nine bits"). The set-id and sticky bits come
/// back only with [`Restore::setid`].
pub const PERMISSION_BITS: u32 = 0o777;

/// Every bit of a mode a writer records: permission, set-id and sticky.
pub const MODE_BITS: u32 = 0o7777;

/// What extract sets back: `restore-metadata`. By default the times, the
/// permission bits and, on Windows, the attributes; the set-id bits and
/// the owner only when asked.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[allow(clippy::struct_excessive_bools)]
pub struct Restore {
    /// The modification and access times, and on Windows the creation
    /// time. The change time is never set: no system lets a program set
    /// it.
    pub times: bool,
    /// The permission bits ([`PERMISSION_BITS`]).
    pub mode: bool,
    /// The set-id and sticky bits too, with [`Self::mode`].
    pub setid: bool,
    /// The owner and group, and how they are found here. Unix only, for
    /// now: Windows keeps them in the security descriptor (step 9f).
    pub owner: Option<OwnerBy>,
    /// Windows' read-only, hidden, system and archive attributes, on
    /// Windows.
    pub win_attributes: bool,
    /// Set the recorded permission bits exactly. Otherwise `umask` takes
    /// bits away, as `tar` does for anyone but root.
    pub same_permissions: bool,
    /// The bits a file or folder isn't given: the umask of the user who
    /// runs the extract. It also gives a file the archive records no mode
    /// for its bits, 0o666 without these.
    pub umask: u32,
    /// Which extended attributes come back: `--xattrs`.
    pub xattrs: Xattrs,
    /// Alternate data streams, on Windows.
    pub streams: bool,
}

/// Which extended attributes extract sets back: `--xattrs`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Xattrs {
    /// None.
    None,
    /// The `user.` namespace only: the default.
    User,
    /// `security.`, `trusted.` and `system.` too, which hold ACLs,
    /// SELinux labels and file capabilities. An access list comes back only
    /// with the exact permission bits, an attribute that grants privileges
    /// only as the set-id bits do, and an overlay's own never
    /// ([`crate::xattrs::Kind`]).
    All,
}

impl Xattrs {
    /// The setting's name in the config file.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::User => "user",
            Self::All => "all",
        }
    }
}

impl std::str::FromStr for Xattrs {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, String> {
        match s.trim() {
            "none" => Ok(Self::None),
            "user" => Ok(Self::User),
            "all" => Ok(Self::All),
            _ => Err(format!("{s:?} isn't user, all or none")),
        }
    }
}

impl Default for Restore {
    fn default() -> Self {
        Self {
            times: true,
            mode: true,
            setid: false,
            owner: None,
            win_attributes: true,
            same_permissions: false,
            umask: 0o022,
            xattrs: Xattrs::User,
            streams: true,
        }
    }
}

impl Restore {
    /// The names of what is set back that a `restore-metadata` list gives:
    /// `times`, `mode`, `win-attributes` and `streams`.
    #[must_use]
    pub fn names(self) -> Vec<&'static str> {
        [
            (self.times, "times"),
            (self.mode, "mode"),
            (self.win_attributes, "win-attributes"),
            (self.streams, "streams"),
        ]
        .into_iter()
        .filter_map(|(on, name)| on.then_some(name))
        .collect()
    }
}

impl std::str::FromStr for Restore {
    type Err = String;

    /// A `restore-metadata` list such as `times,mode`: what it names is set
    /// back, nothing else; `none` sets nothing back. The set-id bits and
    /// the owner are asked for apart from it.
    fn from_str(s: &str) -> std::result::Result<Self, String> {
        let mut r = Self {
            times: false,
            mode: false,
            win_attributes: false,
            streams: false,
            ..Self::default()
        };
        for word in s.split(',').map(str::trim).filter(|w| *w != "none") {
            match word {
                "times" => r.times = true,
                "mode" => r.mode = true,
                "win-attributes" => r.win_attributes = true,
                "streams" => r.streams = true,
                _ => {
                    return Err(format!(
                        "{word:?} isn't times, mode, win-attributes, streams or none"
                    ));
                }
            }
        }
        Ok(r)
    }
}

impl std::str::FromStr for OwnerBy {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, String> {
        match s.trim() {
            "name" => Ok(Self::Name),
            "id" => Ok(Self::Id),
            _ => Err(format!("{s:?} isn't name or id")),
        }
    }
}

impl OwnerBy {
    /// The setting's name in the config file.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Id => "id",
        }
    }
}

impl Restore {
    /// The permission bits the umask takes away, unless the bits are set
    /// exactly.
    const fn taken(&self) -> u32 {
        if self.same_permissions {
            0
        } else {
            self.umask & PERMISSION_BITS
        }
    }

    /// The mode of a file the archive records no mode for, or whose mode
    /// isn't set back: 0o666 without the umask, as a new file gets.
    #[must_use]
    pub const fn file_default(&self) -> u32 {
        0o666 & !(self.umask & PERMISSION_BITS)
    }
}

/// How an owner or group is found on this system: `owner-by`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum OwnerBy {
    /// By its recorded name, and by its id when this system doesn't know
    /// the name or none was recorded.
    Name,
    /// By its recorded id alone.
    Id,
}

/// What one entry gets set to.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Wanted {
    /// The owner's and group's ids, when either is to be set.
    pub owner: Option<(Option<u32>, Option<u32>)>,
    /// The ids the set-uid and set-gid bits are kept for: the entry must
    /// end up owned by them, or the bit is left off.
    pub setid_for: (Option<u32>, Option<u32>),
    pub mode: Option<u32>,
    pub modified: Option<SystemTime>,
    pub accessed: Option<SystemTime>,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub created: Option<SystemTime>,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub win_attributes: Option<u32>,
    /// The extended attributes to set, in order.
    pub xattrs: Vec<(String, Vec<u8>)>,
    /// Whether an attribute that grants privileges comes back at all:
    /// only with the set-id bits, and then only for a file owned by its
    /// recorded owner.
    pub privileged_allowed: bool,
    /// Whether the permission bits are set exactly as recorded, so an
    /// access list, which sets them too, may come back.
    pub exact_mode: bool,
    /// The security descriptor to apply, on Windows with `--same-owner`.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub win_security: Option<Vec<u8>>,
}

/// What went unset across a run, for one note each.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Tally {
    /// The owner and group names not known here, each once.
    unknown_owners: std::collections::BTreeSet<String>,
    unknown_groups: std::collections::BTreeSet<String>,
    owners_unset: usize,
    first_error: Option<String>,
    setid_dropped: usize,
    /// Extended attributes the system refused, and the first reason.
    xattrs_unset: usize,
    first_xattr_error: Option<String>,
    /// Attributes that grant privileges, left off as set-id bits are.
    privileged_dropped: usize,
    /// Access lists left off, as the permission bits aren't exact.
    access_lists_dropped: usize,
    /// An overlay file system's own attributes, never set.
    overlay_dropped: usize,
    /// Security descriptors Windows refused, and the first reason.
    security_unset: usize,
    first_security_error: Option<String>,
    /// Later names of a file made as copies, as no hard link could be.
    links_copied: usize,
    /// Alternate data streams this system can't hold.
    streams_skipped: usize,
    /// Alternate data streams the system refused, and the first reason.
    streams_unset: usize,
    first_stream_error: Option<String>,
    /// Files the system wouldn't give the mark of the web, and the first
    /// reason.
    marks_unset: usize,
    first_mark_error: Option<String>,
}

impl Tally {
    /// Count a later name of a file made as a copy, as no hard link to its
    /// first name could be made.
    pub fn link_copied(&mut self) {
        self.links_copied += 1;
    }

    /// Count an alternate data stream the system refused, keeping the
    /// first reason.
    /// Only Windows writes streams.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn stream_unset(&mut self, why: String) {
        self.streams_unset += 1;
        self.first_stream_error.get_or_insert(why);
    }

    /// Count a file the system wouldn't give the mark of the web, keeping
    /// the first reason.
    /// Only Windows writes streams.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn mark_unset(&mut self, why: String) {
        self.marks_unset += 1;
        self.first_mark_error.get_or_insert(why);
    }

    /// Count `n` alternate data streams this system can't hold.
    pub fn streams_skipped(&mut self, n: usize) {
        self.streams_skipped += n;
    }

    /// Count an owner or group that couldn't be set, keeping the first
    /// reason.
    pub fn unset(&mut self, why: String) {
        self.owners_unset += 1;
        self.first_error.get_or_insert(why);
    }

    /// One line for each kind of thing that went unset.
    pub fn notes(&self) -> Vec<String> {
        let names = |n: usize, what: &str| {
            (n > 0).then(|| {
                if n == 1 {
                    format!("1 {what} name isn't known here, so its id was used")
                } else {
                    format!("{n} {what} names aren't known here, so their ids were used")
                }
            })
        };
        let unset = self.first_error.as_ref().map(|why| {
            let n = self.owners_unset;
            let entries = if n == 1 { "entry" } else { "entries" };
            format!("the owner of {n} {entries} couldn't be set: {why}")
        });
        let dropped = (self.setid_dropped > 0).then(|| {
            let n = self.setid_dropped;
            let (entries, its) = if n == 1 {
                ("entry", "its")
            } else {
                ("entries", "their")
            };
            format!(
                "the set-id bits of {n} {entries} were left off, as {its} owner or group isn't the recorded one"
            )
        });
        let xattrs = self.first_xattr_error.as_ref().map(|why| {
            let n = self.xattrs_unset;
            let what = if n == 1 {
                "1 extended attribute".to_owned()
            } else {
                format!("{n} extended attributes")
            };
            format!("{what} couldn't be set: {why}")
        });
        let counted = |n: usize, one: &str, many: &str, why: &str| {
            (n > 0).then(|| {
                let what = if n == 1 {
                    format!("1 {one} was")
                } else {
                    format!("{n} {many} were")
                };
                format!("{what} left off: {why}")
            })
        };
        let privileged = counted(
            self.privileged_dropped,
            "extended attribute that grants privileges",
            "extended attributes that grant privileges",
            "a file capability, a trusted. attribute and the like come back only with --xattrs all and --preserve-setid, for a file owned by its recorded owner",
        );
        let access_lists = counted(
            self.access_lists_dropped,
            "access list",
            "access lists",
            "an access list sets the permission bits too, so it comes back only when they are set exactly (--same-permissions)",
        );
        let overlay = counted(
            self.overlay_dropped,
            "overlay attribute",
            "overlay attributes",
            "an overlay file system's own attributes are never set back",
        );
        let streams = (self.streams_skipped > 0).then(|| {
            let n = self.streams_skipped;
            if n == 1 {
                "1 alternate data stream was left off: this system can't hold one".to_owned()
            } else {
                format!("{n} alternate data streams were left off: this system can't hold them")
            }
        });
        let refused = self.first_stream_error.as_ref().map(|why| {
            let n = self.streams_unset;
            let what = if n == 1 { "stream" } else { "streams" };
            format!("{n} alternate data {what} couldn't be written: {why}")
        });
        let unmarked = self.first_mark_error.as_ref().map(|why| {
            let n = self.marks_unset;
            let what = if n == 1 { "file" } else { "files" };
            format!("the archive's mark of the web couldn't be put on {n} {what}: {why}")
        });
        let copies = (self.links_copied > 0).then(|| {
            let n = self.links_copied;
            let (links, are) = if n == 1 {
                ("hard link", "it is a copy")
            } else {
                ("hard links", "they are copies")
            };
            format!("{n} {links} couldn't be made here, so {are}")
        });
        let security = self.first_security_error.as_ref().map(|why| {
            let n = self.security_unset;
            let entries = if n == 1 { "entry" } else { "entries" };
            format!("the security descriptor of {n} {entries} couldn't be set: {why}")
        });
        [
            names(self.unknown_owners.len(), "owner"),
            names(self.unknown_groups.len(), "group"),
            unset,
            dropped,
            xattrs,
            privileged,
            access_lists,
            overlay,
            security,
            copies,
            streams,
            refused,
            unmarked,
        ]
        .into_iter()
        .flatten()
        .collect()
    }
}

/// What `restore` sets on an entry recorded with `modified`, `mode` and
/// `meta`, finding owners in `names`.
pub(crate) fn wanted(
    restore: &Restore,
    modified: Option<Time>,
    mode: Option<u32>,
    meta: Option<&EntryMetadata>,
    names: &Names,
    tally: &mut Tally,
) -> Wanted {
    let meta = meta.cloned().unwrap_or_default();
    let time = |t: Option<Time>| t.filter(|_| restore.times).map(Time::to_system_time);
    let bits = if restore.setid {
        MODE_BITS
    } else {
        PERMISSION_BITS
    };
    let owner = restore
        .owner
        .filter(|_| OWNERS_SET_HERE)
        .and_then(|by| owner_ids(&meta, by, names, tally));
    let recorded = |p: &Option<Principal>| p.as_ref().and_then(|p| usable(p.id));
    Wanted {
        setid_for: owner.unwrap_or((recorded(&meta.owner), recorded(&meta.group))),
        owner,
        mode: mode
            .filter(|_| restore.mode)
            .map(|m| m & bits & !restore.taken()),
        modified: time(modified),
        accessed: time(meta.accessed),
        created: time(meta.created),
        win_attributes: meta
            .win_attributes
            .filter(|_| restore.win_attributes)
            .map(|a| a & crate::files::WIN_ATTRIBUTES),
        xattrs: meta
            .xattrs
            .iter()
            .flatten()
            .filter(|x| match restore.xattrs {
                Xattrs::None => false,
                // An overlay's user. attribute is kept, to be counted as
                // left off.
                Xattrs::User => x.name.starts_with("user."),
                Xattrs::All => true,
            })
            .map(|x| (x.name.clone(), x.value.as_bytes().to_vec()))
            .collect(),
        privileged_allowed: restore.setid,
        exact_mode: restore.mode && restore.taken() == 0,
        win_security: security_here(meta.win_security.filter(|_| restore.owner.is_some())),
    }
}

/// The security descriptor to apply, on Windows.
#[cfg(windows)]
fn security_here(sd: Option<der::asn1::OctetString>) -> Option<Vec<u8>> {
    sd.map(|sd| sd.as_bytes().to_vec())
}

/// Only Windows applies security descriptors, so no other system keeps
/// one, or the file it goes on, open.
#[cfg(not(windows))]
fn security_here(_sd: Option<der::asn1::OctetString>) -> Option<Vec<u8>> {
    None
}

/// Whether this system sets owners and groups this way.
const OWNERS_SET_HERE: bool = cfg!(unix);

/// The ids `meta`'s owner and group have here, found `by` name or id;
/// none when neither is recorded.
fn owner_ids(
    meta: &EntryMetadata,
    by: OwnerBy,
    names: &Names,
    tally: &mut Tally,
) -> Option<(Option<u32>, Option<u32>)> {
    let uid = meta.owner.as_ref().and_then(|p| {
        let (id, unknown) = id_of(p, by, |n| names.user_id(n));
        tally.unknown_owners.extend(unknown);
        id
    });
    let gid = meta.group.as_ref().and_then(|p| {
        let (id, unknown) = id_of(p, by, |n| names.group_id(n));
        tally.unknown_groups.extend(unknown);
        id
    });
    (uid.is_some() || gid.is_some()).then_some((uid, gid))
}

/// `id` as an id this system can set: none past `u32::MAX - 1`, as
/// `u32::MAX` means "leave it as it is" to `chown`.
fn usable(id: Option<u64>) -> Option<u32> {
    id.and_then(|id| u32::try_from(id).ok())
        .filter(|id| *id != u32::MAX)
}

/// The id `p` has here, and its name when it was recorded but isn't known
/// here. An id too large for this system is none.
fn id_of(
    p: &Principal,
    by: OwnerBy,
    lookup: impl Fn(&str) -> Option<u32>,
) -> (Option<u32>, Option<String>) {
    let recorded = usable(p.id);
    match (by, p.name.as_deref()) {
        (OwnerBy::Name, Some(name)) => match lookup(name) {
            Some(id) => (Some(id), None),
            None => (recorded, Some(name.to_owned())),
        },
        _ => (recorded, None),
    }
}

/// Set `want` on the open `file`: its owner first, as a change of owner
/// clears the set-id bits and file capabilities, then its extended
/// attributes, its mode, its times, and last its Windows attributes, as
/// read-only would stop the rest. An owner that can't be set goes in `tally`, and the rest is
/// still set. The security descriptor isn't set here: see
/// [`apply_security`].
///
/// # Errors
/// `Io` when the mode, the times or the attributes can't be set.
pub(crate) fn apply(file: &fs::File, want: &Wanted, tally: &mut Tally) -> Result<()> {
    if let Some(ids) = want.owner
        && let Err(e) = set_owner(file, ids)
    {
        tally.unset(e.to_string());
    }
    // Before the mode, which may take away the write access setting an
    // attribute needs; no attribute is cleared by a change of mode.
    set_xattrs(file, want, tally)?;
    if let Some(m) = want.mode {
        let kept = setid_kept(m, want.setid_for, owner_of(file)?);
        if kept != m {
            tally.setid_dropped += 1;
        }
        set_mode(file, kept)?;
    }
    if let Some(times) = file_times(want) {
        file.set_times(times)?;
    }
    if let Some(a) = want.win_attributes {
        set_win_attributes(file, a)?;
    }
    Ok(())
}

/// Set `want`'s extended attributes on `file`, each the system refuses
/// counted in `tally`. An overlay's own attribute is never set, an access
/// list only when the permission bits are exact, and an attribute that
/// grants privileges only when allowed and `file` is a regular file owned
/// by its recorded owner, as a set-uid bit is kept.
fn set_xattrs(file: &fs::File, want: &Wanted, tally: &mut Tally) -> Result<()> {
    use crate::xattrs::Kind;
    if want.xattrs.is_empty() {
        return Ok(());
    }
    let meta = file.metadata()?;
    let privileged_ok = want.privileged_allowed
        && meta.is_file()
        && matches!(want.setid_for.0, Some(uid) if uid == owner_of(file)?.0);
    for (name, value) in &want.xattrs {
        match crate::xattrs::kind(name) {
            Kind::Overlay => {
                tally.overlay_dropped += 1;
                continue;
            }
            Kind::AccessList if !want.exact_mode => {
                tally.access_lists_dropped += 1;
                continue;
            }
            // Other system. attributes (NFSv4 and rich access lists) set
            // the permission bits too.
            Kind::Privileged if !want.exact_mode && name.starts_with("system.") => {
                tally.access_lists_dropped += 1;
                continue;
            }
            Kind::Privileged if !privileged_ok => {
                tally.privileged_dropped += 1;
                continue;
            }
            Kind::User | Kind::AccessList | Kind::Label | Kind::Privileged => {}
        }
        if let Err(e) = crate::xattrs::set(file, name, value) {
            tally.xattrs_unset += 1;
            tally
                .first_xattr_error
                .get_or_insert_with(|| format!("{name:?}: {e}"));
        }
    }
    Ok(())
}

/// Apply the security descriptor `sd` to the open `file`, after every
/// file and link is in place, so an access list that keeps this user out
/// can't stop the extract or leave temp files behind. What Windows
/// refuses goes in `tally`.
pub(crate) fn apply_security(file: &fs::File, sd: &[u8], tally: &mut Tally) {
    count_security(set_win_security(file, sd, false), tally);
}

/// [`apply_security`] for a folder with entries in it: the descriptor is
/// set exactly as recorded, and nothing spreads to what it holds, whose
/// own recorded descriptors stay theirs.
pub(crate) fn apply_folder_security(dir: &fs::File, sd: &[u8], tally: &mut Tally) {
    count_security(set_win_security(dir, sd, true), tally);
}

/// Count in `tally` what of a security descriptor went unset.
fn count_security(result: std::io::Result<Option<std::io::Error>>, tally: &mut Tally) {
    match result {
        Ok(None) => {}
        Ok(Some(owner)) => tally.unset(owner.to_string()),
        Err(e) => {
            tally.security_unset += 1;
            tally.first_security_error.get_or_insert(e.to_string());
        }
    }
}

#[cfg(windows)]
fn set_win_security(
    file: &fs::File,
    sd: &[u8],
    exactly: bool,
) -> std::io::Result<Option<std::io::Error>> {
    if exactly {
        lysis_winfs::set_security_exactly(file, sd)
    } else {
        lysis_winfs::set_security(file, sd)
    }
}

/// Only Windows has security descriptors to set.
#[cfg(not(windows))]
const fn set_win_security(
    _file: &fs::File,
    _sd: &[u8],
    _exactly: bool,
) -> std::io::Result<Option<std::io::Error>> {
    Ok(None)
}

/// The set-uid bit of `mode`: kept only when `owner` (the entry's uid and
/// gid as it ends up) is the uid in `want`; the set-gid bit likewise for
/// the gid. So a set-id entry whose owner wasn't set, or wasn't recorded,
/// never becomes set-id for whoever runs the extract.
const fn setid_kept(mode: u32, want: (Option<u32>, Option<u32>), owner: (u32, u32)) -> u32 {
    const SETUID: u32 = 0o4000;
    const SETGID: u32 = 0o2000;
    let mut m = mode;
    if !matches!(want.0, Some(uid) if uid == owner.0) {
        m &= !SETUID;
    }
    if !matches!(want.1, Some(gid) if gid == owner.1) {
        m &= !SETGID;
    }
    m
}

#[cfg(unix)]
fn owner_of(file: &fs::File) -> std::io::Result<(u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata()?;
    Ok((meta.uid(), meta.gid()))
}

/// Windows has no set-id bits to keep; any owner reads as a match.
#[cfg(not(unix))]
const fn owner_of(_file: &fs::File) -> std::io::Result<(u32, u32)> {
    Ok((0, 0))
}

/// The times to set, if any.
fn file_times(want: &Wanted) -> Option<fs::FileTimes> {
    let mut times = fs::FileTimes::new();
    let mut any = false;
    if let Some(t) = want.modified {
        times = times.set_modified(t);
        any = true;
    }
    if let Some(t) = want.accessed {
        times = times.set_accessed(t);
        any = true;
    }
    let (times, created) = with_created(times, want);
    (any || created).then_some(times)
}

/// `times` with `want`'s creation time, and whether it has one.
#[cfg(windows)]
fn with_created(times: fs::FileTimes, want: &Wanted) -> (fs::FileTimes, bool) {
    use std::os::windows::fs::FileTimesExt;
    match want.created {
        Some(t) => (times.set_created(t), true),
        None => (times, false),
    }
}

/// Only Windows lets a program set a creation time.
#[cfg(not(windows))]
const fn with_created(times: fs::FileTimes, _want: &Wanted) -> (fs::FileTimes, bool) {
    (times, false)
}

#[cfg(unix)]
fn set_owner(file: &fs::File, (uid, gid): (Option<u32>, Option<u32>)) -> std::io::Result<()> {
    use rustix::fs::{Gid, Uid};
    rustix::fs::fchown(file, uid.map(Uid::from_raw), gid.map(Gid::from_raw))?;
    Ok(())
}

#[cfg(not(unix))]
const fn set_owner(_file: &fs::File, _ids: (Option<u32>, Option<u32>)) -> std::io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn set_mode(file: &fs::File, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
const fn set_mode(_file: &fs::File, _mode: u32) -> std::io::Result<()> {
    Ok(())
}

#[cfg(windows)]
fn set_win_attributes(file: &fs::File, attributes: u32) -> std::io::Result<()> {
    lysis_winfs::set_attributes(file, crate::files::WIN_ATTRIBUTES, attributes)
}

#[cfg(not(windows))]
const fn set_win_attributes(_file: &fs::File, _attributes: u32) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    fn names() -> Names {
        Names::parse("ron:x:1000:1000::/:/bin/sh\n", "users:x:100:\n")
    }

    fn meta(owner: Option<Principal>, group: Option<Principal>) -> EntryMetadata {
        EntryMetadata {
            owner,
            group,
            ..EntryMetadata::default()
        }
    }

    fn p(id: Option<u64>, name: Option<&str>) -> Option<Principal> {
        Some(Principal {
            id,
            name: name.map(str::to_owned),
        })
    }

    #[test]
    fn owners_are_found_by_name_then_by_id() {
        let mut tally = Tally::default();
        let restore = Restore {
            owner: Some(OwnerBy::Name),
            ..Restore::default()
        };
        let m = meta(p(Some(5), Some("ron")), p(Some(6), Some("nobody-here")));
        let w = wanted(&restore, None, None, Some(&m), &names(), &mut tally);
        let want = if cfg!(unix) {
            Some((Some(1000), Some(6)))
        } else {
            None
        };
        assert_eq!(w.owner, want);
        let by_id = Restore {
            owner: Some(OwnerBy::Id),
            ..restore
        };
        let w = wanted(&by_id, None, None, Some(&m), &names(), &mut tally);
        let want = if cfg!(unix) {
            Some((Some(5), Some(6)))
        } else {
            None
        };
        assert_eq!(w.owner, want);
        let none = meta(p(Some(u64::MAX), None), None);
        let w = wanted(&restore, None, None, Some(&none), &names(), &mut tally);
        assert_eq!(w.owner, None);
        if cfg!(unix) {
            assert_eq!(
                tally.notes(),
                ["1 group name isn't known here, so its id was used"]
            );
        }
    }

    #[test]
    fn set_id_bits_need_their_owner() {
        assert_eq!(setid_kept(0o6755, (Some(1), Some(2)), (1, 2)), 0o6755);
        assert_eq!(setid_kept(0o6755, (Some(1), Some(2)), (0, 2)), 0o2755);
        assert_eq!(setid_kept(0o6755, (Some(1), None), (1, 2)), 0o4755);
        assert_eq!(setid_kept(0o7755, (None, None), (0, 0)), 0o1755);
        assert_eq!(usable(Some(u64::from(u32::MAX))), None);
        assert_eq!(usable(Some(7)), Some(7));
        let mut t = Tally {
            setid_dropped: 1,
            ..Tally::default()
        };
        assert_eq!(
            t.notes(),
            [
                "the set-id bits of 1 entry were left off, as its owner or group isn't the recorded one"
            ]
        );
        t.setid_dropped = 2;
        assert!(t.notes()[0].starts_with("the set-id bits of 2 entries"));
    }

    #[test]
    fn apply_sets_what_is_wanted_and_passes_over_attributes_elsewhere() {
        let d = tempfile::tempdir().expect("dir");
        let path = d.path().join("f");
        fs::write(&path, b"x").expect("write");
        let file = fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open");
        let when = std::time::UNIX_EPOCH + std::time::Duration::new(1_700_000_000, 500);
        let want = Wanted {
            accessed: Some(when),
            win_attributes: Some(0x20),
            ..Wanted::default()
        };
        let mut tally = Tally::default();
        apply(&file, &want, &mut tally).expect("apply");
        assert_eq!(
            fs::metadata(&path).expect("meta").accessed().expect("t"),
            when
        );
        assert_eq!(tally, Tally::default());
        apply(&file, &Wanted::default(), &mut tally).expect("nothing to set");
    }

    #[test]
    fn lists_parse_and_show() {
        let r: Restore = "times, win-attributes".parse().expect("list");
        assert_eq!(r.names(), ["times", "win-attributes"]);
        let none: Restore = "none".parse().expect("none");
        assert!(none.names().is_empty());
        let e = "times,colour".parse::<Restore>().expect_err("bad");
        assert!(e.contains("colour"), "{e}");
        assert_eq!("id".parse::<OwnerBy>(), Ok(OwnerBy::Id));
        assert_eq!(OwnerBy::Name.name(), "name");
        assert_eq!(OwnerBy::Id.name(), "id");
        assert!("uid".parse::<OwnerBy>().is_err());
    }

    #[test]
    fn notes_count_what_went_unset() {
        let mut t = Tally {
            unknown_owners: ["a".into(), "b".into()].into(),
            ..Tally::default()
        };
        t.unset("not permitted".into());
        t.unset("again".into());
        assert_eq!(
            t.notes(),
            [
                "2 owner names aren't known here, so their ids were used",
                "the owner of 2 entries couldn't be set: not permitted",
            ]
        );
        let mut one = Tally::default();
        one.unset("no".into());
        assert_eq!(one.notes(), ["the owner of 1 entry couldn't be set: no"]);
    }

    #[cfg(unix)]
    #[test]
    fn each_kind_of_attribute_follows_its_rule() {
        use std::os::unix::fs::MetadataExt;
        let d = tempfile::tempdir().expect("dir");
        let p = d.path().join("f");
        fs::write(&p, "x").expect("write");
        let file = fs::OpenOptions::new().write(true).open(&p).expect("open");
        let uid = file.metadata().expect("meta").uid();
        let x = |names: &[&str]| -> Vec<(String, Vec<u8>)> {
            names
                .iter()
                .map(|n| ((*n).to_owned(), b"v".to_vec()))
                .collect()
        };
        let all = x(&[
            "user.overlay.opaque",
            "system.posix_acl_access",
            "system.nfs4_acl",
            "trusted.lysis",
            "nowhere.x",
        ]);
        // Not exact, not allowed: everything but the user one is left off.
        let mut t = Tally::default();
        let loose = Wanted {
            xattrs: all.clone(),
            ..Wanted::default()
        };
        set_xattrs(&file, &loose, &mut t).expect("set");
        assert_eq!(
            (
                t.overlay_dropped,
                t.access_lists_dropped,
                t.privileged_dropped
            ),
            (1, 2, 2)
        );
        // Allowed, but the file isn't owned by its recorded owner.
        let mut t = Tally::default();
        let someone_else = Wanted {
            xattrs: x(&["trusted.lysis"]),
            privileged_allowed: true,
            exact_mode: true,
            setid_for: (Some(uid.wrapping_add(1)), None),
            ..Wanted::default()
        };
        set_xattrs(&file, &someone_else, &mut t).expect("set");
        assert_eq!(t.privileged_dropped, 1);
        // Allowed and owned: set, and what the system refuses counted.
        let mut t = Tally::default();
        let owned = Wanted {
            xattrs: x(&["nowhere.x"]),
            setid_for: (Some(uid), None),
            ..someone_else.clone()
        };
        set_xattrs(&file, &owned, &mut t).expect("set");
        assert_eq!((t.privileged_dropped, t.xattrs_unset), (0, 1));
        // Never on a folder.
        let dir = fs::File::open(d.path()).expect("dir");
        let mut t = Tally::default();
        set_xattrs(&dir, &owned, &mut t).expect("set");
        assert_eq!(t.privileged_dropped, 1);
    }

    #[test]
    fn a_descriptor_windows_refuses_is_counted() {
        let mut t = Tally::default();
        count_security(Ok(None), &mut t);
        assert!(t.notes().is_empty());
        count_security(Ok(Some(std::io::Error::other("not this owner"))), &mut t);
        count_security(Err(std::io::Error::other("denied")), &mut t);
        count_security(Err(std::io::Error::other("again")), &mut t);
        assert_eq!(
            t.notes(),
            [
                "the owner of 1 entry couldn't be set: not this owner",
                "the security descriptor of 2 entries couldn't be set: denied",
            ]
        );
        let mut one = Tally::default();
        count_security(Err(std::io::Error::other("denied")), &mut one);
        assert_eq!(
            one.notes(),
            ["the security descriptor of 1 entry couldn't be set: denied"]
        );
    }

    #[test]
    fn attributes_left_off_are_counted_in_the_singular_too() {
        let t = Tally {
            privileged_dropped: 1,
            access_lists_dropped: 1,
            overlay_dropped: 1,
            ..Tally::default()
        };
        let notes = t.notes();
        assert!(notes[0].starts_with("1 extended attribute that grants privileges was left off"));
        assert!(notes[1].starts_with("1 access list was left off"));
        assert!(notes[2].starts_with("1 overlay attribute was left off"));
    }

    #[test]
    fn streams_and_marks_that_cant_be_written_are_counted() {
        let mut t = Tally::default();
        t.stream_unset("one".into());
        t.mark_unset("two".into());
        assert_eq!(
            t.notes(),
            [
                "1 alternate data stream couldn't be written: one",
                "the archive's mark of the web couldn't be put on 1 file: two"
            ]
        );
        t.stream_unset("three".into());
        t.mark_unset("four".into());
        assert_eq!(
            t.notes(),
            [
                "2 alternate data streams couldn't be written: one",
                "the archive's mark of the web couldn't be put on 2 files: two"
            ]
        );
    }

    #[test]
    fn hard_links_made_as_copies_are_counted() {
        let mut t = Tally::default();
        t.link_copied();
        t.link_copied();
        assert_eq!(
            t.notes(),
            ["2 hard links couldn't be made here, so they are copies"]
        );
    }

    #[test]
    fn the_mode_keeps_set_id_bits_only_when_asked() {
        let mut tally = Tally::default();
        let n = names();
        let exact = Restore {
            same_permissions: true,
            ..Restore::default()
        };
        let plain = wanted(&exact, None, Some(0o4777), None, &n, &mut tally);
        assert_eq!(plain.mode, Some(0o777));
        let masked = wanted(
            &Restore::default(),
            None,
            Some(0o4777),
            None,
            &n,
            &mut tally,
        );
        assert_eq!(masked.mode, Some(0o755));
        assert_eq!(Restore::default().file_default(), 0o644);
        let setid = Restore {
            setid: true,
            ..exact
        };
        let kept = wanted(&setid, None, Some(0o4777), None, &n, &mut tally);
        assert_eq!(kept.mode, Some(0o4777));
        let off = Restore {
            mode: false,
            times: false,
            win_attributes: false,
            ..Restore::default()
        };
        let m = EntryMetadata {
            accessed: Some(Time::from_unix_duration(std::time::Duration::from_secs(1)).expect("t")),
            win_attributes: Some(0x23),
            ..EntryMetadata::default()
        };
        let none = wanted(&off, None, Some(0o4777), Some(&m), &n, &mut tally);
        assert_eq!(none, Wanted::default());
        let on = wanted(&Restore::default(), None, None, Some(&m), &n, &mut tally);
        assert_eq!(on.win_attributes, Some(0x23));
        assert!(on.accessed.is_some());
    }
}
