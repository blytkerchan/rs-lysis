//! The checks on a `PluginManifest` itself, before any signature.

use std::collections::BTreeSet;

use crate::algs::DigestAlgorithm;
use crate::asn1::{PluginManifest, printable_ascii};
use crate::error::{Result, limit, refused, unsupported};
use crate::oids;
use crate::policy::{TrustLimits, TrustPolicy};

/// Whether `name` can be a plugin's name, and so its folder's and program's
/// name on every platform: 1 to 64 of `a-z`, `0-9`, `-`, `_` and `.`,
/// starting with a letter or digit, not ending with `.`, and not a name
/// Windows keeps for a device (`con`, `nul`, `com1` and the like, with or
/// without an extension).
#[must_use]
pub fn good_name(name: &str) -> bool {
    const DEVICES: [&str; 4] = ["con", "prn", "aux", "nul"];
    let stem = name.split('.').next().unwrap_or(name);
    let device = DEVICES.contains(&stem)
        || (stem.len() == 4
            && (stem.starts_with("com") || stem.starts_with("lpt"))
            && stem.as_bytes()[3].is_ascii_digit());
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b))
        && !name.ends_with('.')
        && !device
}

/// The plugin interface versions this build speaks.
pub(crate) const INTERFACE_VERSIONS: [u64; 1] = [1];

/// Check `m` and return its digest algorithm.
pub(crate) fn check(
    m: &PluginManifest,
    policy: &TrustPolicy,
    limits: &TrustLimits,
) -> Result<DigestAlgorithm> {
    if !good_name(&m.name) {
        return refused(
            "a plugin's name must be 1 to 64 of a-z, 0-9, '-', '_' and '.', starting with a letter or digit, and usable as a file name",
        );
    }
    if m.version.is_empty() || m.version.len() > 64 || !printable_ascii(&m.version) {
        return refused("a plugin's version must be 1 to 64 printable ASCII characters");
    }
    if oids::is_strictly_under(&m.plugin_id, &oids::ID_LYSIS_PLUGIN)
        && m.plugin_id.arcs().count() != oids::ID_LYSIS_PLUGIN.arcs().count() + 1
    {
        return refused(format!(
            "{}'s plugin id {} must be one arc under id-lysis-plugin, so the role of each id is plain",
            m.name, m.plugin_id
        ));
    }
    if m.version_number == 0 {
        return refused("a plugin's versionNumber must be at least 1");
    }
    if !INTERFACE_VERSIONS.contains(&m.interface_version) {
        return unsupported(format!(
            "{} speaks plugin interface version {}; this lysis speaks only version 1, so it needs a newer lysis",
            m.name, m.interface_version
        ));
    }
    if m.loadable_arcs.is_some() {
        return unsupported(format!(
            "{} is a loader of unsigned plugins, which this lysis doesn't support yet",
            m.name
        ));
    }
    let Some(digest) = DigestAlgorithm::from_identifier(&m.digest_algorithm) else {
        return refused(format!(
            "{}'s digest algorithm isn't one plugin trust accepts",
            m.name
        ));
    };
    if !policy.digest_allows(digest) {
        return refused(format!(
            "{}'s digest algorithm isn't allowed by the trust policy",
            m.name
        ));
    }
    transforms(m, limits)?;
    binaries(m, digest, limits)?;
    Ok(digest)
}

fn transforms(m: &PluginManifest, limits: &TrustLimits) -> Result<()> {
    if m.transforms.is_empty() {
        return refused(format!("{} offers no transforms", m.name));
    }
    if m.transforms.len() > limits.max_transforms {
        return limit(format!(
            "{} offers more than {} transforms",
            m.name, limits.max_transforms
        ));
    }
    if !oids::child_fits(&m.plugin_id) {
        return refused(format!(
            "{}'s plugin id has no room for its codec and prep arcs",
            m.name
        ));
    }
    let codecs = oids::child(&m.plugin_id, 1);
    let preps = oids::child(&m.plugin_id, 2);
    let mut ids = BTreeSet::new();
    for t in &m.transforms {
        if !oids::is_strictly_under(&t.id, &codecs) && !oids::is_strictly_under(&t.id, &preps) {
            return refused(format!(
                "{} offers {}, which isn't in its codec arc ({codecs}) or prep arc ({preps})",
                m.name, t.id
            ));
        }
        if !ids.insert(t.id) {
            return refused(format!("{} offers {} twice", m.name, t.id));
        }
        if t.writes == 0 || t.max_expansion == Some(0) {
            return refused(format!(
                "{}'s offer of {} has a zero where at least 1 is needed",
                m.name, t.id
            ));
        }
        if t.reads.is_empty() || t.reads.len() > limits.max_reads {
            return refused(format!(
                "{}'s offer of {} must read 1 to {} format versions",
                m.name, t.id, limits.max_reads
            ));
        }
        if t.reads[0] == 0 || t.reads.windows(2).any(|w| w[0] >= w[1]) {
            return refused(format!(
                "{}'s offer of {} must list the format versions it reads ascending, from 1",
                m.name, t.id
            ));
        }
        if !t.reads.contains(&t.writes) {
            return refused(format!(
                "{}'s offer of {} doesn't read the format version it writes",
                m.name, t.id
            ));
        }
    }
    Ok(())
}

fn binaries(m: &PluginManifest, digest: DigestAlgorithm, limits: &TrustLimits) -> Result<()> {
    if m.binaries.is_empty() {
        return refused(format!("{} lists no binaries", m.name));
    }
    if m.binaries.len() > limits.max_binaries {
        return limit(format!(
            "{} lists more than {} binaries",
            m.name, limits.max_binaries
        ));
    }
    let mut platforms = BTreeSet::new();
    for b in &m.binaries {
        if b.platform.is_empty() || b.platform.len() > 64 || !printable_ascii(&b.platform) {
            return refused(format!(
                "{} lists a platform that isn't 1 to 64 printable ASCII characters",
                m.name
            ));
        }
        if !platforms.insert(b.platform.as_str()) {
            return refused(format!(
                "{} lists the platform {} twice",
                m.name, b.platform
            ));
        }
        if b.digest.algorithm != m.digest_algorithm
            || b.digest.digest.as_bytes().len() != digest.output_len()
        {
            return refused(format!(
                "{}'s binary for {} isn't a digest with the manifest's digest algorithm",
                m.name, b.platform
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use der::asn1::{ObjectIdentifier, OctetString};

    use super::*;
    use crate::asn1::{Digest, PluginBinary, TransformOffer};
    use crate::error::ErrorKind;

    const ID: &str = "1.3.6.1.4.1.49974.1.0.1.2.99";

    fn o(s: &str) -> ObjectIdentifier {
        ObjectIdentifier::new(s).unwrap()
    }

    fn good() -> PluginManifest {
        PluginManifest {
            plugin_id: o(ID),
            name: "p".into(),
            version: "1".into(),
            version_number: 1,
            interface_version: 1,
            digest_algorithm: DigestAlgorithm::Sha256.identifier(),
            transforms: vec![TransformOffer {
                id: o(&format!("{ID}.1.1")),
                writes: 1,
                max_expansion: None,
                reads: vec![1],
            }],
            binaries: vec![PluginBinary {
                platform: "x".into(),
                digest: Digest {
                    algorithm: DigestAlgorithm::Sha256.identifier(),
                    digest: OctetString::new(vec![0; 32]).unwrap(),
                },
            }],
            loadable_arcs: None,
        }
    }

    fn refused_by(change: impl FnOnce(&mut PluginManifest), why: &str) {
        refused_with(change, &TrustLimits::default(), why);
    }

    fn refused_with(change: impl FnOnce(&mut PluginManifest), limits: &TrustLimits, why: &str) {
        let mut m = good();
        change(&mut m);
        let e = check(&m, &TrustPolicy::default(), limits).expect_err(why);
        assert!(e.message().contains(why), "{e} doesn't say {why:?}");
    }

    #[test]
    fn a_good_manifest_passes() {
        let d = check(&good(), &TrustPolicy::default(), &TrustLimits::default()).unwrap();
        assert_eq!(d, DigestAlgorithm::Sha256);
    }

    #[test]
    fn names_and_versions() {
        refused_by(|m| m.name = String::new(), "name must be 1 to 64");
        refused_by(|m| m.name = "n".repeat(65), "name must be 1 to 64");
        refused_by(|m| m.version = String::new(), "version must be 1 to 64");
        refused_by(|m| m.version = "v".repeat(65), "version must be 1 to 64");
        refused_by(|m| m.version = "tab\t".into(), "version must be 1 to 64");
        refused_by(|m| m.version_number = 0, "versionNumber must be at least 1");
        refused_by(
            |m| m.digest_algorithm = crate::algs::SignatureAlgorithm::MlDsa87.identifier(),
            "digest algorithm isn't one",
        );
        let mut m = good();
        m.interface_version = 9;
        let e = check(&m, &TrustPolicy::default(), &TrustLimits::default()).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Unsupported);
    }

    #[test]
    fn file_names() {
        for good in [
            "lysis-preflate",
            "a.b_c-1",
            "9",
            "console",
            "com",
            "com10",
            "lpt",
        ] {
            assert!(good_name(good), "{good}");
        }
        let long = "a".repeat(65);
        for bad in [
            "", ".hidden", "-x", "Upper", "a/b", "a\\b", &long, "foo.", "con", "nul.txt", "com1",
            "lpt9.x", "aux", "prn",
        ] {
            assert!(!good_name(bad), "{bad}");
        }
    }

    #[test]
    fn transforms() {
        refused_by(|m| m.transforms.clear(), "offers no transforms");
        let one = TrustLimits {
            max_transforms: 1,
            ..TrustLimits::default()
        };
        refused_with(
            |m| m.transforms.push(m.transforms[0].clone()),
            &one,
            "more than 1 transforms",
        );
        refused_by(|m| m.transforms.push(m.transforms[0].clone()), "twice");
        refused_by(|m| m.transforms[0].writes = 0, "has a zero");
        refused_by(|m| m.transforms[0].max_expansion = Some(0), "has a zero");
        refused_by(|m| m.transforms[0].reads.clear(), "must read 1 to");
        let few = TrustLimits {
            max_reads: 1,
            ..TrustLimits::default()
        };
        refused_with(
            |m| m.transforms[0].reads = vec![1, 2],
            &few,
            "must read 1 to 1",
        );
        refused_by(|m| m.transforms[0].reads = vec![0, 1], "ascending, from 1");
        refused_by(|m| m.transforms[0].reads = vec![1, 1], "ascending, from 1");
        refused_by(|m| m.transforms[0].id = o(ID), "isn't in its codec arc");
        refused_by(
            |m| m.transforms[0].id = o(&format!("{ID}.1")),
            "isn't in its codec arc",
        );
        // An id at der's length limit has no room for its arcs.
        let mut full = o("1.3.6.1.4.1.99999");
        while let Ok(longer) = full.push_arc(1) {
            full = longer;
        }
        refused_by(
            |m| m.plugin_id = full,
            "has no room for its codec and prep arcs",
        );
        // A prep step is in its arc too.
        let mut m = good();
        m.transforms[0].id = o(&format!("{ID}.2.7"));
        assert!(check(&m, &TrustPolicy::default(), &TrustLimits::default()).is_ok());
    }

    #[test]
    fn binaries() {
        refused_by(|m| m.binaries.clear(), "lists no binaries");
        let one = TrustLimits {
            max_binaries: 1,
            ..TrustLimits::default()
        };
        refused_with(
            |m| {
                let mut b = m.binaries[0].clone();
                b.platform = "y".into();
                m.binaries.push(b);
            },
            &one,
            "more than 1 binaries",
        );
        refused_by(
            |m| m.binaries[0].platform = String::new(),
            "printable ASCII",
        );
        refused_by(
            |m| m.binaries[0].platform = "p".repeat(65),
            "printable ASCII",
        );
        refused_by(
            |m| m.binaries[0].platform = "tab\t".into(),
            "printable ASCII",
        );
        refused_by(|m| m.binaries.push(m.binaries[0].clone()), "twice");
        refused_by(
            |m| m.binaries[0].digest.algorithm = DigestAlgorithm::Sha384.identifier(),
            "isn't a digest with the manifest's digest algorithm",
        );
        refused_by(
            |m| m.binaries[0].digest.digest = OctetString::new(vec![0; 31]).unwrap(),
            "isn't a digest with the manifest's digest algorithm",
        );
    }
}
