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
}

impl Default for Restore {
    fn default() -> Self {
        Self {
            times: true,
            mode: true,
            setid: false,
            owner: None,
            win_attributes: true,
        }
    }
}

impl Restore {
    /// The names of what is set back that a `restore-metadata` list gives:
    /// `times`, `mode` and `win-attributes`.
    #[must_use]
    pub fn names(self) -> Vec<&'static str> {
        [
            (self.times, "times"),
            (self.mode, "mode"),
            (self.win_attributes, "win-attributes"),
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
            setid: false,
            owner: None,
            win_attributes: false,
        };
        for word in s.split(',').map(str::trim).filter(|w| *w != "none") {
            match word {
                "times" => r.times = true,
                "mode" => r.mode = true,
                "win-attributes" => r.win_attributes = true,
                _ => {
                    return Err(format!(
                        "{word:?} isn't times, mode, win-attributes or none"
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
    pub mode: Option<u32>,
    pub modified: Option<SystemTime>,
    pub accessed: Option<SystemTime>,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub created: Option<SystemTime>,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub win_attributes: Option<u32>,
}

/// What went unset across a run, for one note each.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Tally {
    unknown_owners: usize,
    unknown_groups: usize,
    owners_unset: usize,
    first_error: Option<String>,
}

impl Tally {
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
        [
            names(self.unknown_owners, "owner"),
            names(self.unknown_groups, "group"),
            unset,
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
    Wanted {
        owner: restore
            .owner
            .filter(|_| OWNERS_SET_HERE)
            .and_then(|by| owner_ids(&meta, by, names, tally)),
        mode: mode.filter(|_| restore.mode).map(|m| m & bits),
        modified: time(modified),
        accessed: time(meta.accessed),
        created: time(meta.created),
        win_attributes: meta
            .win_attributes
            .filter(|_| restore.win_attributes)
            .map(|a| a & crate::files::WIN_ATTRIBUTES),
    }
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
        tally.unknown_owners += usize::from(unknown);
        id
    });
    let gid = meta.group.as_ref().and_then(|p| {
        let (id, unknown) = id_of(p, by, |n| names.group_id(n));
        tally.unknown_groups += usize::from(unknown);
        id
    });
    (uid.is_some() || gid.is_some()).then_some((uid, gid))
}

/// The id `p` has here, and whether its name was recorded but isn't known
/// here. An id too large for this system is none.
fn id_of(p: &Principal, by: OwnerBy, lookup: impl Fn(&str) -> Option<u32>) -> (Option<u32>, bool) {
    let recorded = p.id.and_then(|id| u32::try_from(id).ok());
    match (by, p.name.as_deref()) {
        (OwnerBy::Name, Some(name)) => match lookup(name) {
            Some(id) => (Some(id), false),
            None => (recorded, true),
        },
        _ => (recorded, false),
    }
}

/// Set `want` on the open `file`: its owner first, as a change of owner
/// clears the set-id bits, then its mode, its times, and last its Windows
/// attributes, as read-only would stop the rest. An owner that can't be
/// set goes in `tally`, and the rest is still set.
///
/// # Errors
/// `Io` when the mode, the times or the attributes can't be set.
pub(crate) fn apply(file: &fs::File, want: &Wanted, tally: &mut Tally) -> Result<()> {
    if let Some(ids) = want.owner
        && let Err(e) = set_owner(file, ids)
    {
        tally.unset(e.to_string());
    }
    if let Some(m) = want.mode {
        set_mode(file, m)?;
    }
    if let Some(times) = file_times(want) {
        file.set_times(times)?;
    }
    if let Some(a) = want.win_attributes {
        set_win_attributes(file, a)?;
    }
    Ok(())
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
    if let Some(t) = created(want) {
        times = set_created(times, t);
        any = true;
    }
    any.then_some(times)
}

#[cfg(windows)]
const fn created(want: &Wanted) -> Option<SystemTime> {
    want.created
}

/// Only Windows lets a program set a creation time.
#[cfg(not(windows))]
const fn created(_want: &Wanted) -> Option<SystemTime> {
    None
}

#[cfg(windows)]
fn set_created(times: fs::FileTimes, t: SystemTime) -> fs::FileTimes {
    use std::os::windows::fs::FileTimesExt;
    times.set_created(t)
}

#[cfg(not(windows))]
const fn set_created(times: fs::FileTimes, _t: SystemTime) -> fs::FileTimes {
    times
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
    lysis_winacl::set_attributes(file, crate::files::WIN_ATTRIBUTES, attributes)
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
            unknown_owners: 2,
            unknown_groups: 0,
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

    #[test]
    fn the_mode_keeps_set_id_bits_only_when_asked() {
        let mut tally = Tally::default();
        let n = names();
        let plain = wanted(
            &Restore::default(),
            None,
            Some(0o4777),
            None,
            &n,
            &mut tally,
        );
        assert_eq!(plain.mode, Some(0o777));
        let setid = Restore {
            setid: true,
            ..Restore::default()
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
