//! The path from a signer's certificate to a built-in root, and the checks
//! that depend on where each certificate sits on it.

use der::asn1::ObjectIdentifier;

use crate::cert::Cert;
use crate::error::{Result, limit, refused};
use crate::oids;
use crate::policy::{Roots, TrustLimits, TrustPolicy};

/// A path below a root: `certs[0]` is the signer, the last is signed by
/// `root`.
pub(crate) struct Path<'a> {
    pub(crate) certs: Vec<&'a Cert>,
    pub(crate) root: &'a Cert,
}

/// Find the path from `signer` up through `bundle` to a root, following
/// issuer names. `Ok(None)` when it reaches no root: such a signature is
/// ignored, not refused. A path that reaches a root's name but whose top
/// certificate no root of that name signed is refused.
pub(crate) fn find<'a>(
    signer: &'a Cert,
    bundle: &'a [Cert],
    roots: &'a Roots,
    limits: &TrustLimits,
) -> Result<Option<Path<'a>>> {
    if limits.max_path == 0 {
        return limit("a certificate path below the root is longer than 0 certificates");
    }
    let mut certs = vec![signer];
    loop {
        let top = certs[certs.len() - 1];
        let named: Vec<&Cert> = roots
            .certs
            .iter()
            .filter(|r| r.subject == top.issuer)
            .collect();
        if !named.is_empty() {
            return match named.into_iter().find(|r| top.signed_by(r)) {
                Some(root) => Ok(Some(Path { certs, root })),
                None => refused(
                    "a certificate names a built-in root as its issuer, but no root signed it",
                ),
            };
        }
        let Some(next) = bundle.iter().find(|c| c.subject == top.issuer) else {
            return Ok(None);
        };
        if certs.iter().any(|c| std::ptr::eq(*c, next)) {
            return Ok(None);
        }
        if certs.len() >= limits.max_path {
            return limit(format!(
                "a certificate path below the root is longer than {} certificates",
                limits.max_path
            ));
        }
        certs.push(next);
    }
}

impl Path<'_> {
    /// Why the trust policy doesn't let this path's root anchor anything, if
    /// it doesn't: distrusted, or of an algorithm it no longer allows. Such a
    /// path counts as reaching no root, so the spare root can take over.
    pub(crate) fn untrusted_root(&self, policy: &TrustPolicy) -> Option<String> {
        let root = self.root;
        if policy.is_distrusted(&root.digest) || policy.is_distrusted(&root.key_digest) {
            return Some("a signature's path ends at a root the trust policy distrusts".to_owned());
        }
        (!policy.root_allows(root.key_alg)).then(|| {
            format!(
                "a signature's path ends at a {} root, which the trust policy doesn't allow",
                root.key_alg.name()
            )
        })
    }

    /// Check every certificate where it sits, at `now` (seconds since the
    /// epoch), under `policy`.
    pub(crate) fn check(&self, policy: &TrustPolicy, now: u64) -> Result<()> {
        let root = self.root;
        if let Some((_, _, Some(n))) = root.basic
            && self.certs.len() - 1 > usize::from(n)
        {
            return refused("the path is longer than the root's path length allows");
        }
        for (i, c) in self.certs.iter().enumerate() {
            // The top certificate's signature was verified when its root was
            // chosen.
            let issuer = self.certs.get(i + 1).copied();
            if issuer.is_some_and(|issuer| !c.signed_by(issuer)) {
                return refused("a certificate's signature doesn't verify with its issuer's key");
            }
            if !policy.certificate_allows(c.key_alg) {
                return refused(format!(
                    "a certificate below the root has a {} key, which isn't allowed there",
                    c.key_alg.name()
                ));
            }
            if !c.valid_at(now) {
                return refused("a certificate on the path isn't valid now");
            }
            if policy.is_distrusted(&c.digest) || policy.is_distrusted(&c.key_digest) {
                return refused("a certificate on the path is distrusted by the trust policy");
            }
            if c.arcs.is_none() {
                return refused("a certificate below the root has no pluginArcs");
            }
            if i == 0 {
                signer_rules(c)?;
            } else {
                ca_rules(c, i - 1)?;
            }
        }
        Ok(())
    }

    /// Whether every certificate below the root allows `id`.
    pub(crate) fn allows(&self, id: &ObjectIdentifier) -> bool {
        self.certs.iter().all(|c| c.arcs_allow(id))
    }
}

/// The signer: an end entity that may sign plugins and nothing else.
fn signer_rules(c: &Cert) -> Result<()> {
    if matches!(c.basic, Some((_, true, _))) {
        return refused("the signer's certificate is a CA certificate");
    }
    if !c.signs_only() {
        return refused("the signer's key usage must be digitalSignature only");
    }
    let Some(eku) = &c.eku else {
        return refused("the signer's certificate has no extended key usage");
    };
    lysis_purposes(eku, "the signer's")
}

/// A CA below the root, with `below` CA certificates under it on the path.
fn ca_rules(c: &Cert, below: usize) -> Result<()> {
    if !c.is_ca() {
        return refused(
            "an intermediate certificate isn't a CA (critical basicConstraints with cA)",
        );
    }
    if let Some((_, _, Some(n))) = c.basic
        && below > usize::from(n)
    {
        return refused("the path is longer than an intermediate's path length allows");
    }
    if !c.signs_certificates() {
        return refused("an intermediate's key usage doesn't allow signing certificates");
    }
    match &c.eku {
        Some(eku) => lysis_purposes(eku, "an intermediate's"),
        None => Ok(()),
    }
}

/// A critical extended key usage with only Lysis purposes, plugin signing
/// among them. `anyExtendedKeyUsage` isn't a Lysis purpose, so it never
/// counts.
fn lysis_purposes(eku: &crate::cert::Eku, whose: &str) -> Result<()> {
    if !eku.critical {
        return refused(format!("{whose} extended key usage isn't critical"));
    }
    if eku
        .purposes
        .iter()
        .any(|p| !oids::is_strictly_under(p, &oids::ID_LYSIS_PURPOSE))
    {
        return refused(format!(
            "{whose} extended key usage has a purpose that isn't Lysis's"
        ));
    }
    if !eku.purposes.contains(&oids::ID_LYSIS_KP_PLUGIN_SIGNING) {
        return refused(format!(
            "{whose} extended key usage doesn't allow signing plugins"
        ));
    }
    Ok(())
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use lysis_testkit::lysis_trust::asn1::PluginArc;
    use lysis_testkit::{CertSpec, Key, NOW, oid};

    use super::*;

    #[test]
    fn a_root_path_length_is_kept() {
        let root_key = Key::slh_dsa(3);
        let mut root = CertSpec::ca("Short Root", "Short Root", Vec::new());
        root.arcs = None;
        root.basic = Some((true, true, Some(0)));
        let root = root.issue(&root_key, &root_key);
        let arcs = || vec![PluginArc::Subtree(oid("1.3.6.1.4.1.49974.1.0.1.2"))];
        let issuing_key = Key::ml_dsa(4);
        let issuing = Cert::parse(
            &CertSpec::ca("Issuing", "Short Root", arcs()).issue(&issuing_key, &root_key),
        )
        .unwrap();
        let signer = Cert::parse(
            &CertSpec::signer("Signer", "Issuing", arcs()).issue(&Key::ml_dsa(5), &issuing_key),
        )
        .unwrap();
        let roots = Roots::from_der(&[&root]).unwrap();
        let bundle = vec![issuing];
        let path = find(&signer, &bundle, &roots, &TrustLimits::default())
            .unwrap()
            .unwrap();
        let e = path.check(&TrustPolicy::default(), NOW).unwrap_err();
        assert!(e.message().contains("root's path length"), "{e}");
    }
}
