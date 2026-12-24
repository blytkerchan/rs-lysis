//! The DER types of a signed plugin manifest (`docs/design.md`, the ASN.1
//! module `Lysis-Format-1`, which uses explicit tags).

use der::asn1::{Any, ContextSpecific, ObjectIdentifier, OctetString};
use der::{Decode, Encode, Reader, Sequence, Tag, TagMode, TagNumber, Writer};

/// `AlgorithmIdentifier`, RFC 5280 section 4.1.1.2.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct AlgorithmIdentifier {
    /// The algorithm.
    pub algorithm: ObjectIdentifier,
    /// Its parameters: absent for every algorithm plugin trust accepts.
    #[asn1(optional = "true")]
    pub parameters: Option<Any>,
}

/// A digest that names its algorithm.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct Digest {
    /// The hash.
    pub algorithm: AlgorithmIdentifier,
    /// The digest: 32, 48 or 64 octets.
    pub digest: OctetString,
}

/// One entry of `pluginArcs` or `loadableArcs`: `exact [0]` or
/// `subtree [1]`, explicitly tagged. (Encoded by hand: der's derived
/// `Choice` doesn't set the constructed bit on an explicit tag.)
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PluginArc {
    /// This id only.
    Exact(ObjectIdentifier),
    /// This id and every id under it.
    Subtree(ObjectIdentifier),
}

impl PluginArc {
    fn tagged(&self) -> ContextSpecific<ObjectIdentifier> {
        let (n, id) = match self {
            Self::Exact(id) => (0, id),
            Self::Subtree(id) => (1, id),
        };
        ContextSpecific {
            tag_number: TagNumber(n),
            tag_mode: TagMode::Explicit,
            value: *id,
        }
    }
}

impl<'a> Decode<'a> for PluginArc {
    type Error = der::Error;

    fn decode<R: Reader<'a>>(reader: &mut R) -> der::Result<Self> {
        let tag = Tag::peek(reader)?;
        let n = match tag {
            Tag::ContextSpecific {
                constructed: true,
                number,
            } if number.value() <= 1 => number,
            _ => return Err(tag.unexpected_error(None).into()),
        };
        let t = ContextSpecific::<ObjectIdentifier>::decode(reader)?;
        Ok(if n.value() == 0 {
            Self::Exact(t.value)
        } else {
            Self::Subtree(t.value)
        })
    }
}

impl Encode for PluginArc {
    fn encoded_len(&self) -> der::Result<der::Length> {
        self.tagged().encoded_len()
    }

    fn encode(&self, writer: &mut impl Writer) -> der::Result<()> {
        self.tagged().encode(writer)
    }
}

impl PluginArc {
    /// Whether this entry allows `id`, comparing components.
    #[must_use]
    pub fn allows(&self, id: &ObjectIdentifier) -> bool {
        match self {
            Self::Exact(a) => a == id,
            Self::Subtree(a) => crate::oids::is_under_or_at(id, a),
        }
    }
}

/// A transform a plugin offers, signed.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct TransformOffer {
    /// Under `{ pluginId 1 }` (a codec) or `{ pluginId 2 }` (a prep step).
    pub id: ObjectIdentifier,
    /// The format version its forward direction writes.
    pub writes: u64,
    /// The most output per input octet, if it has an inherent bound.
    #[asn1(optional = "true")]
    pub max_expansion: Option<u64>,
    /// Every format version it reads, ascending; includes `writes`.
    pub reads: Vec<u64>,
}

/// One platform's binary.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct PluginBinary {
    /// A Rust target triple, such as `x86_64-unknown-linux-musl`.
    pub platform: String,
    /// The digest of the program file.
    pub digest: Digest,
}

/// What a plugin says it is, and what its signers sign.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct PluginManifest {
    /// The plugin's own OID.
    pub plugin_id: ObjectIdentifier,
    /// Its name: also its folder's and program's name.
    pub name: String,
    /// Its version, for people.
    pub version: String,
    /// Higher is newer; chooses between installed builds.
    pub version_number: u64,
    /// The plugin protocol version it speaks.
    pub interface_version: u64,
    /// The hash for `signerId` and the binaries.
    pub digest_algorithm: AlgorithmIdentifier,
    /// What it offers.
    pub transforms: Vec<TransformOffer>,
    /// Each platform's binary.
    pub binaries: Vec<PluginBinary>,
    /// Loaders only: where what it loads may offer ids.
    #[asn1(context_specific = "0", optional = "true")]
    pub loadable_arcs: Option<Vec<PluginArc>>,
}

/// One signer's signature.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct SignerInfo {
    /// The digest of the signer's whole DER certificate, with the manifest's
    /// `digestAlgorithm`.
    pub signer_id: Digest,
    /// The signature algorithm: the signer key's.
    pub algorithm: AlgorithmIdentifier,
    /// The signature over the DER `PluginSignedContext`.
    pub signature: OctetString,
}

/// A signature and its timestamps.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct PluginSignature {
    /// The signature.
    pub signer_info: SignerInfo,
    /// RFC 3161 timestamp tokens: carried, and checked from step 4c2.
    #[asn1(optional = "true")]
    pub timestamps: Option<Vec<Any>>,
}

/// The file beside a plugin: `<name>.lysplugin`.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct SignedPluginManifest {
    /// What is signed.
    pub plugin_manifest: PluginManifest,
    /// One to eight signatures.
    pub signatures: Vec<PluginSignature>,
    /// Each signer's certificate and the intermediates, not the root.
    pub certificates: Vec<Any>,
    /// CRLs: carried, and checked from step 4c2.
    #[asn1(context_specific = "0", optional = "true")]
    pub crls: Option<Vec<Any>>,
}

/// What each signer signs, never stored.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct PluginSignedContext {
    /// `id-lysis-pluginSignature`.
    pub purpose: ObjectIdentifier,
    /// This signer.
    pub signer_id: Digest,
    /// All of the signer's algorithms (one, as no hybrid is accepted).
    pub algorithms: Vec<AlgorithmIdentifier>,
    /// The manifest.
    pub plugin_manifest: PluginManifest,
}

/// `pluginArcs`, the value of the critical certificate extension.
pub type PluginArcs = Vec<PluginArc>;

/// Whether `s` is printable ASCII (space to tilde).
#[must_use]
pub fn printable_ascii(s: &str) -> bool {
    s.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    fn o(s: &str) -> ObjectIdentifier {
        ObjectIdentifier::new(s).unwrap()
    }

    #[test]
    fn arcs_use_explicit_context_tags() {
        let e = PluginArc::Exact(o("1.2.3")).to_der().unwrap();
        assert_eq!(e[0], 0xa0);
        let s = PluginArc::Subtree(o("1.2.3")).to_der().unwrap();
        assert_eq!(s[0], 0xa1);
        assert_eq!(
            PluginArc::from_der(&s).unwrap(),
            PluginArc::Subtree(o("1.2.3"))
        );
        assert_eq!(
            PluginArc::from_der(&e).unwrap(),
            PluginArc::Exact(o("1.2.3"))
        );
        let v: PluginArcs = vec![PluginArc::Subtree(o("1.2.3")), PluginArc::Exact(o("1.2"))];
        assert_eq!(PluginArcs::from_der(&v.to_der().unwrap()).unwrap(), v);
        // Implicit, primitive or other tags are refused.
        assert!(PluginArc::from_der(&[0x80, 0x02, 0x2a, 0x03]).is_err());
        assert!(PluginArc::from_der(&[0xa2, 0x04, 0x06, 0x02, 0x2a, 0x03]).is_err());
        assert!(PluginArc::from_der(&[0x06, 0x02, 0x2a, 0x03]).is_err());
        assert!(PluginArc::Exact(o("1.2.3")).allows(&o("1.2.3")));
        assert!(!PluginArc::Exact(o("1.2.3")).allows(&o("1.2.3.1")));
        assert!(PluginArc::Subtree(o("1.2.3")).allows(&o("1.2.3.1")));
        assert!(!PluginArc::Subtree(o("1.2.3")).allows(&o("1.2.30")));
    }

    #[test]
    fn printable() {
        assert!(printable_ascii("lysis 1.0 ~"));
        assert!(!printable_ascii("tab\t"));
        assert!(!printable_ascii("é"));
    }
}
