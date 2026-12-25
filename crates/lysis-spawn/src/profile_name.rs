//! The name of a plugin's AppContainer profile on Windows, which says which
//! run of Lysis made it, so a later run can remove what a killed one left
//! (Ronald, 2026-12-25: "Make sure they can be garbage collected if lysis
//! is killed"). It is plain text, so its tests run everywhere.

use std::fmt;

/// What every plugin profile's name starts with. The shared profile an
/// earlier build made is this without the final dot.
pub const PREFIX: &str = "Vlinder.Lysis.Plugin.";

/// The longest name Windows takes for an AppContainer profile, which the
/// longest name here fits (see the tests).
#[cfg(test)]
pub const MAX_MONIKER: usize = 64;

/// A per-start profile's name: `Vlinder.Lysis.Plugin.<pid>.<created>.<unique>`,
/// with the process id of the Lysis that made it (lower-case hex, no
/// leading zeros), that process's creation time (a `FILETIME`, 16 hex
/// digits), so a process id used again isn't taken for it, and 16 hex
/// digits that no other start of that process uses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProfileName {
    /// The owner's process id.
    pub pid: u32,
    /// The owner's creation time.
    pub created: u64,
    /// Unique among the owner's starts.
    pub unique: u64,
}

impl fmt::Display for ProfileName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{PREFIX}{:x}.{:016x}.{:016x}",
            self.pid, self.created, self.unique
        )
    }
}

/// Lower-case hex digits only, `min..=max` of them.
fn hex(s: &str, min: usize, max: usize) -> Option<u64> {
    let ok = (min..=max).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    ok.then(|| u64::from_str_radix(s, 16).ok()).flatten()
}

impl ProfileName {
    /// The name `s` if it is exactly one this module makes, else `None`:
    /// nothing else is ever swept.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let mut parts = s.strip_prefix(PREFIX)?.split('.');
        let (pid, created, unique) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some() || (pid.len() > 1 && pid.starts_with('0')) {
            return None;
        }
        Some(Self {
            pid: u32::try_from(hex(pid, 1, 8)?).ok()?,
            created: hex(created, 16, 16)?,
            unique: hex(unique, 16, 16)?,
        })
    }
}

/// Whether the run of Lysis that made a profile still runs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Owner {
    /// It does: its plugin may still run in the profile.
    Running,
    /// It is gone (its process id is free or someone else's), and with it
    /// its job object, which kills the plugin when its last handle closes.
    Gone,
    /// It can't be told (no access to the process): kept, to be safe.
    Unknown,
}

impl Owner {
    /// Whether the profile may be removed.
    #[must_use]
    pub const fn orphans(self) -> bool {
        matches!(self, Self::Gone)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
#[path = "profile_name_tests.rs"]
mod tests;
