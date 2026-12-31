//! Symbolic links inside an archive: the form of a link's target, and
//! whether a target resolves inside the archive.
//!
//! A target is resolved the way the operating system would resolve it, but
//! against the archive's own entries rather than a disk: from the link's
//! own folder, one component at a time, through every link on the way.
//! A `..` that rises above the archive's root leads out of it, and so does
//! more than `max-link-hops` links on the way, which also stops a loop.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::error::{Error, Result};
use crate::format::LinkEntry;

/// The longest target a link may hold, in octets.
pub const MAX_TARGET: usize = 4096;

/// Why a link can't be kept.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkProblem {
    /// Its target rises above the archive's root.
    Outside,
    /// More links than allowed lie on the way to its target, or they loop.
    TooManyLinks,
}

impl LinkProblem {
    /// The problem in words, for `path`, with the hop limit `max_hops`.
    #[must_use]
    pub fn describe(self, path: &str, max_hops: u64) -> String {
        match self {
            Self::Outside => format!("the link {path:?} leads outside the archive"),
            Self::TooManyLinks => {
                format!("the link {path:?} goes through more than {max_hops} links")
            }
        }
    }
}

/// Check a link's target text on its own: 1 to [`MAX_TARGET`] octets,
/// relative, `/`-separated with no empty component, no backslash, colon or
/// control character, and in Unicode NFC. `.` and `..` are allowed; whether
/// they lead out of the archive is [`Resolver`]'s to say.
///
/// # Errors
/// [`Error::Format`] naming the target and the reason.
pub fn check_target(target: &str) -> Result<()> {
    target_problem(target).map_or(Ok(()), |why| Err(Error::Format(why)))
}

/// What [`check_target`] finds wrong with `target`, in words.
#[must_use]
pub fn target_problem(target: &str) -> Option<String> {
    let why = if target.is_empty() || target.len() > MAX_TARGET {
        Some("it is empty or longer than 4096 octets")
    } else if target.starts_with('/') {
        Some("it is absolute")
    } else if target.split('/').any(str::is_empty) {
        Some("it has an empty component")
    } else if target.contains(['\\', ':']) {
        Some("it has a backslash or a colon")
    } else if target.chars().any(char::is_control) {
        Some("it has a control character")
    } else if !unicode_normalization::is_nfc(target) {
        Some("it is not in Unicode NFC")
    } else {
        None
    };
    why.map(|why| format!("bad link target {target:?}: {why}"))
}

/// Resolves links against one set of them, remembering each link it has
/// resolved.
pub struct Resolver<'a> {
    links: &'a BTreeMap<String, LinkEntry>,
    max_hops: u64,
    /// What each link resolved to: the path it leads to (empty for the
    /// root) and the links followed on the way, itself not counted.
    done: HashMap<String, std::result::Result<(String, u64), LinkProblem>>,
    busy: HashSet<String>,
}

impl<'a> Resolver<'a> {
    /// A resolver over `links`, allowing `max_hops` links on the way to
    /// any one target.
    #[must_use]
    pub fn new(links: &'a BTreeMap<String, LinkEntry>, max_hops: u64) -> Self {
        Self {
            links,
            max_hops,
            done: HashMap::new(),
            busy: HashSet::new(),
        }
    }

    /// Where the link at `path` leads, as an archive path (empty for the
    /// root).
    ///
    /// # Errors
    /// The [`LinkProblem`] that keeps it from resolving inside.
    ///
    /// # Panics
    /// When `path` names no link of the set.
    pub fn resolve(&mut self, path: &str) -> std::result::Result<String, LinkProblem> {
        self.link(path, self.max_hops).map(|(to, _)| to)
    }

    /// The first link, in path order, that doesn't resolve inside, with
    /// its problem.
    pub fn first_problem(&mut self) -> Option<(String, LinkProblem)> {
        let links = self.links;
        links
            .keys()
            .find_map(|p| self.resolve(p).err().map(|e| (p.clone(), e)))
    }

    /// Resolve the link at `path` with at most `budget` links on the way.
    fn link(&mut self, path: &str, budget: u64) -> std::result::Result<(String, u64), LinkProblem> {
        if let Some(r) = self.done.get(path) {
            return match r {
                Ok((_, hops)) if *hops > budget => Err(LinkProblem::TooManyLinks),
                r => r.clone(),
            };
        }
        if !self.busy.insert(path.to_owned()) {
            return Err(LinkProblem::TooManyLinks);
        }
        let entry = &self.links[path];
        let folder = path.rsplit_once('/').map_or("", |(f, _)| f);
        let result = self.walk(folder, &entry.target, budget);
        self.busy.remove(path);
        // A walk cut short by the budget may succeed with a larger one.
        if result != Err(LinkProblem::TooManyLinks) {
            self.done.insert(path.to_owned(), result.clone());
        }
        result
    }

    /// Follow `target` from the folder `from`, with at most `budget` links.
    fn walk(
        &mut self,
        from: &str,
        target: &str,
        budget: u64,
    ) -> std::result::Result<(String, u64), LinkProblem> {
        let mut at: Vec<String> = if from.is_empty() {
            Vec::new()
        } else {
            from.split('/').map(str::to_owned).collect()
        };
        let mut hops = 0u64;
        for part in target.split('/') {
            match part {
                "." => {}
                ".." => {
                    at.pop().ok_or(LinkProblem::Outside)?;
                }
                name => {
                    at.push(name.to_owned());
                    let here = at.join("/");
                    if self.links.contains_key(&here) {
                        let left = budget
                            .checked_sub(hops + 1)
                            .ok_or(LinkProblem::TooManyLinks)?;
                        let (to, inner) = self.link(&here, left)?;
                        hops += inner + 1;
                        at = if to.is_empty() {
                            Vec::new()
                        } else {
                            to.split('/').map(str::to_owned).collect()
                        };
                    }
                }
            }
        }
        Ok((at.join("/"), hops))
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    fn set(links: &[(&str, &str)]) -> BTreeMap<String, LinkEntry> {
        links
            .iter()
            .map(|(p, t)| {
                (
                    (*p).to_owned(),
                    LinkEntry {
                        path: (*p).to_owned(),
                        target: (*t).to_owned(),
                        modified: None,
                    },
                )
            })
            .collect()
    }

    #[test]
    fn targets_are_checked_on_their_own() {
        for ok in ["a", "../a", "./a/../b", "é", "a/.."] {
            check_target(ok).expect(ok);
        }
        let long = "a".repeat(MAX_TARGET + 1);
        for bad in [
            "", "/a", "a//b", "a/", "a\\b", "c:x", "a\u{7}", "e\u{301}", &long,
        ] {
            let e = check_target(bad).expect_err(bad).to_string();
            assert!(e.contains("bad link target"), "{e}");
        }
    }

    #[test]
    fn targets_resolve_through_links_on_the_way() {
        let links = set(&[
            ("a", "d/e"),
            ("b", "a/../../d/e/f.txt"),
            ("c/up", ".."),
            ("c/self", "."),
            ("x", "c/up/a/f"),
        ]);
        let mut r = Resolver::new(&links, 40);
        assert_eq!(r.resolve("a").expect("a"), "d/e");
        assert_eq!(r.resolve("b").expect("b"), "d/e/f.txt");
        assert_eq!(r.resolve("c/up").expect("up"), "");
        assert_eq!(r.resolve("c/self").expect("self"), "c");
        assert_eq!(r.resolve("x").expect("x"), "d/e/f");
        assert_eq!(r.first_problem(), None);
    }

    #[test]
    fn leaving_the_root_or_looping_is_a_problem() {
        let links = set(&[("d/l", "../../x"), ("p", "q"), ("q", "p")]);
        let mut r = Resolver::new(&links, 40);
        assert_eq!(r.resolve("d/l"), Err(LinkProblem::Outside));
        assert_eq!(r.resolve("p"), Err(LinkProblem::TooManyLinks));
        assert_eq!(
            r.first_problem(),
            Some(("d/l".to_owned(), LinkProblem::Outside))
        );
        assert!(
            LinkProblem::Outside
                .describe("d/l", 40)
                .contains("outside the archive")
        );
        assert!(
            LinkProblem::TooManyLinks
                .describe("p", 40)
                .contains("more than 40 links")
        );
    }

    #[test]
    fn the_hop_limit_counts_every_link_on_the_way() {
        // l0 -> l1 -> l2 -> l3 -> f: three links on l0's way.
        let links = set(&[("l0", "l1"), ("l1", "l2"), ("l2", "l3"), ("l3", "f")]);
        assert_eq!(Resolver::new(&links, 3).resolve("l0").expect("3"), "f");
        assert_eq!(
            Resolver::new(&links, 2).resolve("l0"),
            Err(LinkProblem::TooManyLinks)
        );
        // A link resolved first with room to spare is still counted whole.
        let mut r = Resolver::new(&links, 2);
        assert_eq!(r.resolve("l2").expect("l2"), "f");
        assert_eq!(r.resolve("l0"), Err(LinkProblem::TooManyLinks));
        assert_eq!(r.resolve("l1").expect("l1"), "f");
    }
}
