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
    /// The name `s` if it is one this module makes, else `None`: nothing
    /// else is ever swept. Windows compares profile names without regard to
    /// case and may store them in lower case, so the prefix is matched so
    /// too; the rest is lower-case hex, as made.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let n = PREFIX.len();
        if !s.get(..n)?.eq_ignore_ascii_case(PREFIX) {
            return None;
        }
        let mut parts = s[n..].split('.');
        let (pid, created, unique) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some() || (pid.len() > 1 && pid.starts_with('0')) {
            return None;
        }
        let pid = u32::try_from(hex(pid, 1, 8)?).ok()?;
        // The System Idle Process and System: never a run of Lysis.
        if pid == 0 || pid == 4 {
            return None;
        }
        Some(Self {
            pid,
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

/// What looking at a profile's owner found, for [`Owner::of`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Look {
    /// Opening the process failed with this Win32 error.
    OpenFailed(u32),
    /// It opened; its creation time, if it could be read, and whether it
    /// has ended (signalled), if the wait could tell.
    Opened {
        /// Its creation time.
        created: Option<u64>,
        /// Whether it has ended.
        ended: Option<bool>,
    },
}

/// `ERROR_INVALID_PARAMETER`: no process has that id.
const NO_SUCH_PROCESS: u32 = 87;

impl Owner {
    /// The owner a look found, for a profile made by the run created at
    /// `created`. A process id that is free, or now belongs to a process
    /// created at another time, or a process that has ended (by then its
    /// handles, the job's among them, are closed, so its plugin is being
    /// killed), is gone; anything that can't be told is kept.
    #[must_use]
    pub const fn of(look: Look, created: u64) -> Self {
        match look {
            Look::OpenFailed(NO_SUCH_PROCESS) => Self::Gone,
            Look::OpenFailed(_) => Self::Unknown,
            Look::Opened {
                created: Some(t), ..
            } if t != created => Self::Gone,
            Look::Opened { created: None, .. } | Look::Opened { ended: None, .. } => Self::Unknown,
            Look::Opened {
                ended: Some(true), ..
            } => Self::Gone,
            Look::Opened {
                ended: Some(false), ..
            } => Self::Running,
        }
    }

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
