//! Owner and group names, from the system's user and group files.
//!
//! Lysis is built statically against musl, whose own lookups read the same
//! two files, so reading them here finds what the C library would. Names a
//! directory service alone knows aren't found: the numeric id still is.

use std::sync::OnceLock;

/// The users and the groups of one system, by id and by name.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Names {
    users: Vec<(u32, String)>,
    groups: Vec<(u32, String)>,
}

impl Names {
    /// The names this system's user and group files give, read once.
    #[must_use]
    pub fn system() -> &'static Self {
        static NAMES: OnceLock<Names> = OnceLock::new();
        NAMES.get_or_init(|| {
            let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
            Self::parse(&read(USERS), &read(GROUPS))
        })
    }

    /// The names in `users` and `groups`, in the format of `/etc/passwd`
    /// and `/etc/group`: a name, a colon, a field, a colon and the id, on
    /// each line. A line that doesn't fit is passed over.
    #[must_use]
    pub fn parse(users: &str, groups: &str) -> Self {
        Self {
            users: entries(users),
            groups: entries(groups),
        }
    }

    /// The name of the user `id`, if known.
    #[must_use]
    pub fn user_name(&self, id: u32) -> Option<&str> {
        name_of(&self.users, id)
    }

    /// The id of the user `name`, if known.
    #[must_use]
    pub fn user_id(&self, name: &str) -> Option<u32> {
        id_of(&self.users, name)
    }

    /// The name of the group `id`, if known.
    #[must_use]
    pub fn group_name(&self, id: u32) -> Option<&str> {
        name_of(&self.groups, id)
    }

    /// The id of the group `name`, if known.
    #[must_use]
    pub fn group_id(&self, name: &str) -> Option<u32> {
        id_of(&self.groups, name)
    }
}

/// The users file.
#[cfg(unix)]
const USERS: &str = "/etc/passwd";
/// The groups file.
#[cfg(unix)]
const GROUPS: &str = "/etc/group";
/// No such files: a name is never found.
#[cfg(not(unix))]
const USERS: &str = "";
/// No such files: a name is never found.
#[cfg(not(unix))]
const GROUPS: &str = "";

fn entries(text: &str) -> Vec<(u32, String)> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split(':');
            let name = fields.next()?;
            let id = fields.nth(1)?.parse().ok()?;
            let plain = !name.is_empty() && !name.starts_with(['#', '+', '-']);
            plain.then(|| (id, name.to_owned()))
        })
        .collect()
}

fn name_of(list: &[(u32, String)], id: u32) -> Option<&str> {
    list.iter().find(|(i, _)| *i == id).map(|(_, n)| n.as_str())
}

fn id_of(list: &[(u32, String)], name: &str) -> Option<u32> {
    list.iter().find(|(_, n)| n == name).map(|(i, _)| *i)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn names_and_ids_come_from_the_files() {
        let n = Names::parse(
            "root:x:0:0:root:/root:/bin/sh\n# note\n+nis::\nron:x:1000:1000::/home/ron:/bin/sh\nbad:x:nope\nron2:x:1000:1000\n:x:5:5\n",
            "root:x:0:\nusers:x:100:ron\n",
        );
        assert_eq!(n.user_name(1000), Some("ron"));
        assert_eq!(n.user_id("ron"), Some(1000));
        assert_eq!(n.user_id("bad"), None);
        assert_eq!(n.user_name(7), None);
        assert_eq!(n.user_name(5), None, "an empty name is passed over");
        assert_eq!(n.group_name(100), Some("users"));
        assert_eq!(n.group_id("root"), Some(0));
        assert_eq!(n.group_id("nobody"), None);
        let _ = Names::system();
    }
}
