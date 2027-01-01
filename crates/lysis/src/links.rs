//! Symbolic links inside an archive: the form of a link's target, and
//! whether a target resolves inside the archive.
//!
//! A target may climb with `..` only at its start, before any name, and
//! from there it only goes down. So whether it stays inside depends on
//! nothing but its own folder: its `..` may not climb above the root.
//! Going down through other links keeps it inside, since each of those
//! stays inside too. This holds however a system reads `..` (Windows
//! applies it to the path's text before it follows a link, POSIX after)
//! and whether or not it folds case or knows short names, since a later
//! `..` could otherwise climb back out of a name the archive reads as a
//! plain folder but the system reads as a link. It also means that
//! removing a link never makes another one lead out.
//!
//! [`Resolver`] still follows each target through the links on its way, as
//! the operating system would, to count the links against `max-link-hops`
//! (which also stops links that loop) and to say where each link leads. It
//! works on a [`PathTree`] of the paths, and keeps where each link leads
//! as a node of that tree, so its work and memory are linear in the paths
//! and the targets.

use std::collections::HashMap;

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
/// relative, `/`-separated with no empty component, `..` only before any
/// name, no backslash, colon or control character, and in Unicode NFC.
/// Whether its `..` climb above the root is [`Resolver`]'s to say.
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
    } else if up_after_a_name(target) {
        Some("it has '..' after a name")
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

/// Whether a `..` follows a name in `target`.
fn up_after_a_name(target: &str) -> bool {
    target
        .split('/')
        .filter(|c| *c != ".")
        .skip_while(|c| *c == "..")
        .any(|c| c == "..")
}

/// The root's node in every [`PathTree`].
const ROOT: usize = 0;

/// Paths as a tree: a node for each path and for each folder on its way.
pub struct PathTree<'a> {
    parent: Vec<usize>,
    name: Vec<&'a str>,
    children: HashMap<(usize, &'a str), usize>,
    /// The link at each node, as an index into `links`.
    link: Vec<Option<usize>>,
    file: Vec<bool>,
    /// Each link's path, target and node.
    links: Vec<(&'a str, &'a str, usize)>,
    by_path: HashMap<&'a str, usize>,
}

/// Where a link leads: a node of its [`PathTree`], then names the tree
/// doesn't hold, if any.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Place {
    node: usize,
    /// The names past `node`, as the rest of targets from an octet on: a
    /// link's index and the octet. Empty when the tree holds the place.
    beyond: Vec<(usize, usize)>,
}

impl<'a> PathTree<'a> {
    /// The tree of `links`, `files` and `folders`, none of which may share
    /// a path.
    pub fn new(
        links: impl IntoIterator<Item = &'a LinkEntry>,
        files: impl IntoIterator<Item = &'a str>,
        folders: impl IntoIterator<Item = &'a str>,
    ) -> Self {
        let mut t = Self {
            parent: vec![ROOT],
            name: vec![""],
            children: HashMap::new(),
            link: vec![None],
            file: vec![false],
            links: Vec::new(),
            by_path: HashMap::new(),
        };
        for l in links {
            let node = t.insert(&l.path);
            t.link[node] = Some(t.links.len());
            t.by_path.insert(&l.path, t.links.len());
            t.links.push((&l.path, &l.target, node));
        }
        for f in files {
            let node = t.insert(f);
            t.file[node] = true;
        }
        for f in folders {
            t.insert(f);
        }
        t
    }

    fn insert(&mut self, path: &'a str) -> usize {
        let mut node = ROOT;
        for part in path.split('/') {
            let next = self.parent.len();
            let parent = node;
            node = *self.children.entry((parent, part)).or_insert(next);
            if node == next {
                self.parent.push(parent);
                self.name.push(part);
                self.link.push(None);
                self.file.push(false);
            }
        }
        node
    }

    /// Whether `place` is a folder the tree holds: the root, or a path with
    /// something under it or an empty-folder entry.
    #[must_use]
    pub fn is_folder(&self, place: &Place) -> bool {
        place.beyond.is_empty() && !self.file[place.node] && self.link[place.node].is_none()
    }

    /// Whether `place` is nothing the tree holds.
    #[must_use]
    pub fn dangles(&self, place: &Place) -> bool {
        !place.beyond.is_empty()
    }

    /// The path of the deepest node the tree holds on the way to `place`:
    /// empty for the root.
    #[must_use]
    pub fn held_path(&self, place: &Place) -> String {
        let mut parts = Vec::new();
        let mut n = place.node;
        while n != ROOT {
            parts.push(self.name[n]);
            n = self.parent[n];
        }
        parts.reverse();
        parts.join("/")
    }

    /// The names past [`Self::held_path`] on the way to `place`, in order.
    pub fn beyond_names<'s>(&'s self, place: &'s Place) -> impl Iterator<Item = &'a str> + 's {
        let links = &self.links;
        place
            .beyond
            .iter()
            .flat_map(move |&(i, from)| links[i].1[from..].split('/'))
            .filter(|c| *c != ".")
    }
}

/// Resolves the links of one [`PathTree`], remembering where each leads.
pub struct Resolver<'t, 'a> {
    tree: &'t PathTree<'a>,
    max_hops: u64,
    /// Where each link leads, with the links followed on the way (itself
    /// not counted); none until resolved, or when it ran out of hops,
    /// which a larger budget may not.
    done: Vec<Option<std::result::Result<(Place, u64), LinkProblem>>>,
    busy: Vec<bool>,
}

impl<'t, 'a> Resolver<'t, 'a> {
    /// A resolver over `tree`, allowing `max_hops` links on the way to any
    /// one target.
    #[must_use]
    pub fn new(tree: &'t PathTree<'a>, max_hops: u64) -> Self {
        Self {
            tree,
            max_hops,
            done: vec![None; tree.links.len()],
            busy: vec![false; tree.links.len()],
        }
    }

    /// Where the link at `path` leads.
    ///
    /// # Errors
    /// The [`LinkProblem`] that keeps it from resolving inside.
    ///
    /// # Panics
    /// When `path` names no link of the tree.
    pub fn resolve(&mut self, path: &str) -> std::result::Result<Place, LinkProblem> {
        let i = self.tree.by_path[path];
        self.link(i, self.max_hops).map(|(at, _)| at)
    }

    /// Every link that doesn't resolve inside, with its problem, in the
    /// order the tree was given them.
    pub fn problems(&mut self) -> Vec<(String, LinkProblem)> {
        let tree = self.tree;
        (0..tree.links.len())
            .filter_map(|i| {
                self.link(i, self.max_hops)
                    .err()
                    .map(|e| (tree.links[i].0.to_owned(), e))
            })
            .collect()
    }

    /// The first link that doesn't resolve inside, with its problem.
    pub fn first_problem(&mut self) -> Option<(String, LinkProblem)> {
        let tree = self.tree;
        (0..tree.links.len()).find_map(|i| {
            self.link(i, self.max_hops)
                .err()
                .map(|e| (tree.links[i].0.to_owned(), e))
        })
    }

    /// Resolve link `i` with at most `budget` links on the way.
    fn link(&mut self, i: usize, budget: u64) -> std::result::Result<(Place, u64), LinkProblem> {
        if let Some(r) = &self.done[i] {
            return match r {
                Ok((_, hops)) if *hops > budget => Err(LinkProblem::TooManyLinks),
                r => r.clone(),
            };
        }
        if self.busy[i] {
            return Err(LinkProblem::TooManyLinks);
        }
        self.busy[i] = true;
        let result = self.walk(i, budget);
        self.busy[i] = false;
        if result != Err(LinkProblem::TooManyLinks) {
            self.done[i] = Some(result.clone());
        }
        result
    }

    /// Follow link `i`'s target from its folder, with at most `budget`
    /// links on the way.
    fn walk(&mut self, i: usize, budget: u64) -> std::result::Result<(Place, u64), LinkProblem> {
        let tree = self.tree;
        let (_, target, node) = tree.links[i];
        let mut at = Place {
            node: tree.parent[node],
            beyond: Vec::new(),
        };
        // Whether this target's own names past the tree are in `beyond`.
        let mut own = false;
        let mut hops = 0u64;
        let mut from = 0usize;
        let mut named = false;
        for part in target.split('/') {
            let start = from;
            from += part.len() + 1;
            if part == "." {
                continue;
            }
            if part == ".." {
                // Only before any name, which every target is checked for,
                // so `at` is still a node of the tree.
                if named || at.node == ROOT {
                    return Err(LinkProblem::Outside);
                }
                at.node = tree.parent[at.node];
                continue;
            }
            named = true;
            if !at.beyond.is_empty() {
                if !own {
                    at.beyond.push((i, start));
                    own = true;
                }
                continue;
            }
            match tree.children.get(&(at.node, part)) {
                None => {
                    at.beyond.push((i, start));
                    own = true;
                }
                Some(&c) => match tree.link[c] {
                    None => at.node = c,
                    Some(l) => {
                        let left = budget
                            .checked_sub(hops + 1)
                            .ok_or(LinkProblem::TooManyLinks)?;
                        let (to, inner) = self.link(l, left)?;
                        hops += inner + 1;
                        at = to;
                    }
                },
            }
        }
        Ok((at, hops))
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    fn set(links: &[(&str, &str)]) -> Vec<LinkEntry> {
        links
            .iter()
            .map(|(p, t)| LinkEntry {
                meta: None,
                path: (*p).to_owned(),
                target: (*t).to_owned(),
                modified: None,
            })
            .collect()
    }

    #[test]
    fn targets_are_checked_on_their_own() {
        for ok in [
            "a", "../a", "./a/b", "é", "../../.", "./../a", "..", "a/./b",
        ] {
            check_target(ok).expect(ok);
        }
        let long = "a".repeat(MAX_TARGET + 1);
        for (bad, why) in [
            ("", "empty"),
            ("/a", "absolute"),
            ("a//b", "empty component"),
            ("a/", "empty component"),
            ("a/..", "'..' after a name"),
            ("../a/../b", "'..' after a name"),
            ("./a/./..", "'..' after a name"),
            ("a\\b", "backslash"),
            ("c:x", "colon"),
            ("a\u{7}", "control"),
            ("e\u{301}", "NFC"),
            (long.as_str(), "longer"),
        ] {
            let e = check_target(bad).expect_err(bad).to_string();
            assert!(e.contains(why), "{bad:?}: {e}");
        }
    }

    fn split(tree: &PathTree<'_>, at: &Place) -> (String, Vec<String>) {
        let names = tree.beyond_names(at).map(str::to_owned).collect();
        (tree.held_path(at), names)
    }

    #[test]
    fn targets_resolve_through_links_on_the_way() {
        let links = set(&[
            ("a", "d/e"),
            ("b", "a/f.txt"),
            ("c/up", ".."),
            ("c/self", "."),
            ("x", "c/up/a/./g/h"),
            ("n", "nothing/here"),
            ("u", "b/under"),
        ]);
        let tree = PathTree::new(&links, ["d/e/f.txt"], ["k"]);
        let mut r = Resolver::new(&tree, 40);
        let a = r.resolve("a").expect("a");
        assert!(tree.is_folder(&a) && !tree.dangles(&a));
        assert_eq!(split(&tree, &a), ("d/e".to_owned(), vec![]));
        let b = r.resolve("b").expect("b");
        assert!(!tree.is_folder(&b) && !tree.dangles(&b), "a file");
        let up = r.resolve("c/up").expect("up");
        assert!(tree.is_folder(&up));
        assert_eq!(split(&tree, &up).0, "");
        assert!(tree.is_folder(&r.resolve("c/self").expect("self")));
        let x = r.resolve("x").expect("x");
        assert!(tree.dangles(&x) && !tree.is_folder(&x));
        assert_eq!(
            split(&tree, &x),
            ("d/e".to_owned(), vec!["g".to_owned(), "h".to_owned()])
        );
        let n = r.resolve("n").expect("n");
        assert_eq!(
            split(&tree, &n),
            (String::new(), vec!["nothing".to_owned(), "here".to_owned()])
        );
        // Names past the tree from two targets, the inner one's first.
        let u = r.resolve("u").expect("u");
        assert_eq!(
            split(&tree, &u),
            ("d/e/f.txt".to_owned(), vec!["under".to_owned()])
        );
        let links = set(&[("p", "q/r"), ("s", "p/t")]);
        let tree = PathTree::new(&links, [], []);
        let s = Resolver::new(&tree, 40).resolve("s").expect("s");
        assert_eq!(
            split(&tree, &s),
            (
                String::new(),
                vec!["q".to_owned(), "r".to_owned(), "t".to_owned()]
            )
        );
        let mut r = Resolver::new(&tree, 40);
        assert_eq!(r.first_problem(), None);
        assert!(r.problems().is_empty());
    }

    #[test]
    fn leaving_the_root_or_looping_is_a_problem() {
        let links = set(&[("d/l", "../../x"), ("p", "q"), ("q", "p"), ("v", "d/l/y")]);
        let tree = PathTree::new(&links, [], []);
        let mut r = Resolver::new(&tree, 40);
        assert_eq!(r.resolve("d/l"), Err(LinkProblem::Outside));
        assert_eq!(r.resolve("p"), Err(LinkProblem::TooManyLinks));
        assert_eq!(r.resolve("v"), Err(LinkProblem::Outside));
        assert_eq!(
            r.first_problem(),
            Some(("d/l".to_owned(), LinkProblem::Outside))
        );
        assert_eq!(r.problems().len(), 4);
        // A '..' after a name, which no checked target has, leads out.
        let links = set(&[("w", "k/../k")]);
        let tree = PathTree::new(&links, [], ["k"]);
        assert_eq!(
            Resolver::new(&tree, 40).resolve("w"),
            Err(LinkProblem::Outside)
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
        let tree = PathTree::new(&links, ["f"], []);
        Resolver::new(&tree, 3).resolve("l0").expect("3");
        assert_eq!(
            Resolver::new(&tree, 2).resolve("l0"),
            Err(LinkProblem::TooManyLinks)
        );
        // A link resolved first with room to spare is still counted whole.
        let mut r = Resolver::new(&tree, 2);
        r.resolve("l2").expect("l2");
        assert_eq!(r.resolve("l0"), Err(LinkProblem::TooManyLinks));
        r.resolve("l1").expect("l1");
    }

    #[test]
    fn many_links_through_one_long_chain_stay_cheap() {
        // Long targets chained to the limit, and many links through the
        // end: each keeps a node, never a copy of the path it leads to.
        let mut pairs = vec![("l0".to_owned(), "a/".repeat(1000) + "a")];
        for i in 1..40 {
            pairs.push((
                format!("l{i}"),
                format!("l{}/{}b", i - 1, "b/".repeat(1000)),
            ));
        }
        for i in 0..20_000 {
            pairs.push((format!("m{i}"), "l39/x".to_owned()));
        }
        let links: Vec<LinkEntry> = pairs
            .iter()
            .map(|(p, t)| LinkEntry {
                meta: None,
                path: p.clone(),
                target: t.clone(),
                modified: None,
            })
            .collect();
        let tree = PathTree::new(&links, [], []);
        let mut r = Resolver::new(&tree, 40);
        assert_eq!(r.first_problem(), None);
        let m = r.resolve("m19999").expect("m");
        assert_eq!(tree.held_path(&m), "");
        assert_eq!(tree.beyond_names(&m).count(), 1001 + 39 * 1001 + 1);
    }
}
