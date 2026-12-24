//! Plugin steps in the format: the manifest's `transformsUsed` table, the
//! indexes that blobs and prep steps hold into it, and the rules a content's
//! prep steps must follow (see "Plugins" in `docs/design.md`).
//!
//! The table counts across the chain of manifests: an index counts from the
//! first manifest's first entry, and each manifest lists only the entries it
//! adds. This version runs no plugins, so every plugin step is refused, but
//! only after its index and its role have been checked, so a damaged archive
//! is reported as damaged and a good one names the plugin it needs.

use der::asn1::ObjectIdentifier;

use crate::error::{Error, Result, format_err};
use crate::format::{
    CODEC_CMIX_RESERVED, CODEC_OPENZL_RESERVED, Content, ID_LYSIS_PLUGIN, PREP_RESERVED, StepId,
    TransformUse,
};

/// The most octets an `impl` string may have.
pub const MAX_IMPL: usize = 128;

/// What a transform does in a content's pipeline. The role is in the id:
/// under a plugin's own arc, `{ pluginId 1 }` holds its codecs and
/// `{ pluginId 2 }` its prep steps.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    /// The final codec of a blob.
    Codec,
    /// A prep step of a content.
    Prep,
}

impl Role {
    const fn name(self) -> &'static str {
        match self {
            Self::Codec => "a codec",
            Self::Prep => "a prep step",
        }
    }
}

/// The role of an id under Vlinder's plugin arc, `{ id-lysis-plugin n r ... }`,
/// or `None` for an id under any other arc, whose plugin's own manifest says
/// where its arc ends.
///
/// # Errors
/// [`Error::Format`] for an id under Vlinder's plugin arc that is outside
/// its plugin's codec and prep arcs.
pub fn role_of(id: &ObjectIdentifier) -> Result<Option<Role>> {
    let base: Vec<u32> = ID_LYSIS_PLUGIN.arcs().collect();
    let arcs: Vec<u32> = id.arcs().collect();
    if !arcs.starts_with(&base) {
        return Ok(None);
    }
    match arcs.get(base.len() + 1..) {
        Some([1, _, ..]) => Ok(Some(Role::Codec)),
        Some([2, _, ..]) => Ok(Some(Role::Prep)),
        _ => format_err(format!(
            "the plugin step {id} is outside its plugin's codec and prep arcs"
        )),
    }
}

/// Check an `impl` string: 1 to 128 octets of printable ASCII.
///
/// # Errors
/// [`Error::Format`] naming `what` when it isn't.
pub fn check_impl(s: &str, what: &str) -> Result<()> {
    if s.is_empty() || s.len() > MAX_IMPL {
        return format_err(format!("{what} must be 1 to {MAX_IMPL} octets"));
    }
    if !s.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return format_err(format!("{what} must be printable ASCII"));
    }
    Ok(())
}

/// Check one manifest's own table: present only with entries, each with a
/// format version of at least 1, a valid `impl` and, under Vlinder's plugin
/// arc, an id in a codec or prep arc.
///
/// # Errors
/// [`Error::Format`] for the first rule the table breaks.
pub fn check_table(table: Option<&[TransformUse]>) -> Result<()> {
    let Some(table) = table else {
        return Ok(());
    };
    if table.is_empty() {
        return format_err("a manifest has an empty table of plugin steps");
    }
    for t in table {
        if t.format_version == 0 {
            return format_err(format!(
                "the plugin step {} has format version 0; versions start at 1",
                t.id
            ));
        }
        check_impl(&t.implementation, "a plugin step's implementation")?;
        role_of(&t.id)?;
    }
    Ok(())
}

/// Join the tables of a chain, oldest manifest first, into the one table
/// that indexes count in.
///
/// # Errors
/// [`Error::Format`] when an entry appears twice, in one manifest or two.
pub fn join_tables(tables: Vec<Vec<TransformUse>>) -> Result<Vec<TransformUse>> {
    let mut all: Vec<TransformUse> = Vec::new();
    for t in tables.into_iter().flatten() {
        if all.contains(&t) {
            return format_err(format!(
                "the archive lists the same plugin step twice: format {} of {}",
                t.format_version, t.id
            ));
        }
        all.push(t);
    }
    Ok(all)
}

/// Check a content's prep fields: `preppedSize` is there exactly when there
/// are prep steps, and is the last step's output size; a built-in step
/// names its implementation and a plugin step doesn't.
///
/// # Errors
/// A message for the first rule the content breaks; the caller decides
/// whether that is a damaged archive or a caller's mistake.
pub fn check_content_prep(c: &Content) -> std::result::Result<(), String> {
    match (c.prep.last(), c.prepped_size) {
        (None, None) => return Ok(()),
        (None, Some(_)) => return Err("a content has a prepped size but no prep steps".into()),
        (Some(_), None) => return Err("a content has prep steps but no prepped size".into()),
        (Some(last), Some(size)) => {
            if last.output_size != size {
                return Err("a content's last prep step's size isn't its prepped size".into());
            }
        }
    }
    for step in &c.prep {
        match (step.kind, &step.implementation) {
            (StepId::Builtin(_), None) => {
                return Err("a built-in prep step must name its implementation".into());
            }
            (StepId::Plugin(_), Some(_)) => {
                return Err("a plugin prep step must not name an implementation".into());
            }
            (StepId::Builtin(_), Some(s)) => {
                check_impl(s, "a prep step's implementation").map_err(|e| e.to_string())?;
            }
            (StepId::Plugin(_), None) => {}
        }
    }
    Ok(())
}

/// Why a built-in value this version doesn't run is refused: a reserved
/// value is never written, so an archive holding one is damaged; any other
/// unknown value needs a newer lysis.
#[must_use]
pub fn builtin_refusal(role: Role, value: u32) -> Error {
    let reserved = match role {
        Role::Codec => match value {
            CODEC_OPENZL_RESERVED => Some(
                "the built-in codec value 3 is reserved and never written; \
                 OpenZL is the lysis-openzl plugin",
            ),
            CODEC_CMIX_RESERVED => {
                Some("the built-in codec value 4 (cmix) is reserved and never written")
            }
            _ => None,
        },
        Role::Prep => match value {
            1 | 2 => Some("is reserved and never written; preflate is the lysis-preflate plugin"),
            v if PREP_RESERVED.contains(&v) => Some("is reserved and never written"),
            _ => None,
        },
    };
    match (role, reserved) {
        (Role::Prep, Some(m)) => Error::Format(format!("the built-in prep value {value} {m}")),
        (Role::Codec, Some(m)) => Error::Format(m.into()),
        (Role::Codec, None) => Error::Unsupported(format!("the built-in codec value {value}")),
        (Role::Prep, None) => Error::Unsupported(format!("the built-in prep value {value}")),
    }
}

/// Look up a plugin step, as `role`, in the chain's table, and say why it
/// can't run: the index must be inside the table and the entry's role must
/// be `role`, or the archive is damaged; otherwise it needs a plugin.
#[must_use]
pub fn plugin_refusal(table: &[TransformUse], index: u64, role: Role) -> Error {
    let Some(t) = usize::try_from(index).ok().and_then(|i| table.get(i)) else {
        return Error::Format(format!(
            "a {} refers to plugin step {index}, but the archive lists {}",
            match role {
                Role::Codec => "blob",
                Role::Prep => "prep step",
            },
            table.len()
        ));
    };
    match role_of(&t.id) {
        Err(e) => return e,
        Ok(Some(r)) if r != role => {
            return Error::Format(format!(
                "the plugin step {} is {}, not {}",
                t.id,
                r.name(),
                role.name()
            ));
        }
        Ok(_) => {}
    }
    Error::NeedsPlugin(format!(
        "one that reads format {} of {} (written by {})",
        t.format_version, t.id, t.implementation
    ))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::format::{Digest, PrepStep};
    use crate::hash::HashAlgorithm;

    fn oid(s: &str) -> ObjectIdentifier {
        s.parse().expect("oid")
    }

    fn entry(id: &str, v: u32) -> TransformUse {
        TransformUse {
            id: oid(id),
            format_version: v,
            implementation: "x 1".into(),
        }
    }

    #[test]
    fn roles_come_from_the_arc_under_vlinder_plugins() {
        assert_eq!(
            role_of(&oid("1.3.6.1.4.1.49974.1.0.1.2.2.1.1")).expect("ok"),
            Some(Role::Codec)
        );
        assert_eq!(
            role_of(&oid("1.3.6.1.4.1.49974.1.0.1.2.1.2.1")).expect("ok"),
            Some(Role::Prep)
        );
        assert_eq!(role_of(&oid("1.3.6.1.4.1.99999.1.1")).expect("ok"), None);
        for bad in [
            "1.3.6.1.4.1.49974.1.0.1.2",
            "1.3.6.1.4.1.49974.1.0.1.2.1",
            "1.3.6.1.4.1.49974.1.0.1.2.1.1",
            "1.3.6.1.4.1.49974.1.0.1.2.1.3.1",
        ] {
            assert!(role_of(&oid(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn impl_strings_are_short_printable_ascii() {
        assert!(check_impl("zstd 1.5.7", "x").is_ok());
        assert!(check_impl(&"a".repeat(128), "x").is_ok());
        assert!(check_impl(&"a".repeat(129), "x").is_err());
        assert!(check_impl("", "x").is_err());
        assert!(check_impl("é", "x").is_err());
        assert!(check_impl("a\u{7f}", "x").is_err());
    }

    #[test]
    fn tables_are_checked_and_joined() {
        assert!(check_table(None).is_ok());
        assert!(check_table(Some(&[])).is_err());
        let good = entry("1.3.6.1.4.1.49974.1.0.1.2.2.1.1", 1);
        assert!(check_table(Some(std::slice::from_ref(&good))).is_ok());
        let mut bad = good.clone();
        bad.format_version = 0;
        assert!(check_table(Some(&[bad])).is_err());
        let mut bad = good.clone();
        bad.implementation = String::new();
        assert!(check_table(Some(&[bad])).is_err());
        let other = entry("1.3.6.1.4.1.49974.1.0.1.2.2.1.1", 2);
        assert_eq!(
            join_tables(vec![vec![good.clone()], vec![], vec![other.clone()]])
                .expect("ok")
                .len(),
            2
        );
        assert!(join_tables(vec![vec![good.clone()], vec![good]]).is_err());
    }

    fn content(prep: Vec<PrepStep>, prepped: Option<u64>) -> Content {
        let d = Digest::of(HashAlgorithm::Sha2_256, b"x");
        Content {
            original_digest: d.clone(),
            original_size: 1,
            prep,
            parts: vec![d],
            restored_digest: None,
            prepped_size: prepped,
        }
    }

    fn step(kind: StepId, implementation: Option<&str>, size: u64) -> PrepStep {
        PrepStep {
            kind,
            implementation: implementation.map(Into::into),
            reversible: true,
            output_size: size,
            params: None,
        }
    }

    #[test]
    fn prep_fields_must_agree() {
        assert!(check_content_prep(&content(vec![], None)).is_ok());
        assert!(check_content_prep(&content(vec![], Some(1))).is_err());
        let b = step(StepId::Builtin(1), Some("p 1"), 5);
        assert!(check_content_prep(&content(vec![b.clone()], None)).is_err());
        assert!(check_content_prep(&content(vec![b.clone()], Some(6))).is_err());
        assert!(check_content_prep(&content(vec![b], Some(5))).is_ok());
        let p = step(StepId::Plugin(0), None, 5);
        assert!(check_content_prep(&content(vec![p], Some(5))).is_ok());
        let p = step(StepId::Plugin(0), Some("p 1"), 5);
        assert!(check_content_prep(&content(vec![p], Some(5))).is_err());
        let b = step(StepId::Builtin(1), None, 5);
        assert!(check_content_prep(&content(vec![b], Some(5))).is_err());
        let b = step(StepId::Builtin(1), Some("tab\there"), 5);
        assert!(check_content_prep(&content(vec![b], Some(5))).is_err());
    }

    #[test]
    fn refusals_say_what_is_wrong() {
        assert!(matches!(builtin_refusal(Role::Codec, 3), Error::Format(_)));
        assert!(matches!(builtin_refusal(Role::Codec, 4), Error::Format(_)));
        assert!(matches!(
            builtin_refusal(Role::Codec, 9),
            Error::Unsupported(_)
        ));
        assert!(matches!(builtin_refusal(Role::Prep, 2), Error::Format(_)));
        assert!(matches!(
            builtin_refusal(Role::Prep, 9),
            Error::Unsupported(_)
        ));
        let table = vec![
            entry("1.3.6.1.4.1.49974.1.0.1.2.2.1.1", 1),
            entry("1.3.6.1.4.1.99999.7", 1),
            entry("1.3.6.1.4.1.49974.1.0.1.2.2.9", 1),
        ];
        assert!(matches!(
            plugin_refusal(&table, 0, Role::Codec),
            Error::NeedsPlugin(_)
        ));
        assert!(matches!(
            plugin_refusal(&table, 0, Role::Prep),
            Error::Format(_)
        ));
        assert!(matches!(
            plugin_refusal(&table, 1, Role::Prep),
            Error::NeedsPlugin(_)
        ));
        assert!(matches!(
            plugin_refusal(&table, 2, Role::Codec),
            Error::Format(_)
        ));
        assert!(matches!(
            plugin_refusal(&table, 3, Role::Prep),
            Error::Format(_)
        ));
        assert!(matches!(
            plugin_refusal(&table, u64::MAX, Role::Codec),
            Error::Format(_)
        ));
    }
}
