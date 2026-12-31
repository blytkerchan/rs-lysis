//! The signature and digest algorithms plugin trust accepts.
//!
//! Exactly two signature algorithms (Ronald, 2026-12-24): SLH-DSA-SHA2-256s
//! for the roots, ML-DSA-87 for every certificate below them and for plugin
//! signatures. Both are used in pure mode: certificates with an empty
//! context string, as RFC 9881 and RFC 9909 say, and plugin signatures with
//! the context `"Lysis plugin"`. The pre-hash variants are refused, and so is
//! an `AlgorithmIdentifier` with parameters.

use der::asn1::ObjectIdentifier;
use sha2::Digest as _;

use crate::asn1::AlgorithmIdentifier;
use crate::oids;

/// A signature algorithm.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum SignatureAlgorithm {
    /// ML-DSA-87 (FIPS 204), NIST category 5.
    MlDsa87,
    /// SLH-DSA-SHA2-256s (FIPS 205), NIST category 5.
    SlhDsaSha2_256s,
}

impl SignatureAlgorithm {
    /// Every algorithm this build knows.
    pub const ALL: [Self; 2] = [Self::MlDsa87, Self::SlhDsaSha2_256s];

    /// The algorithm an OID names, if it is one of these.
    #[must_use]
    pub fn from_oid(oid: &ObjectIdentifier) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.oid() == *oid)
    }

    /// The algorithm an `AlgorithmIdentifier` names: one of these, with its
    /// parameters absent.
    #[must_use]
    pub fn from_identifier(id: &AlgorithmIdentifier) -> Option<Self> {
        id.parameters
            .is_none()
            .then(|| Self::from_oid(&id.algorithm))
            .flatten()
    }

    /// Its OID.
    #[must_use]
    pub const fn oid(self) -> ObjectIdentifier {
        match self {
            Self::MlDsa87 => oids::ID_ML_DSA_87,
            Self::SlhDsaSha2_256s => oids::ID_SLH_DSA_SHA2_256S,
        }
    }

    /// Its `AlgorithmIdentifier`, parameters absent.
    #[must_use]
    pub const fn identifier(self) -> AlgorithmIdentifier {
        AlgorithmIdentifier {
            algorithm: self.oid(),
            parameters: None,
        }
    }

    /// The length of its public key, in octets.
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa87 => 2592,
            Self::SlhDsaSha2_256s => 64,
        }
    }

    /// Its name, for messages.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa87 => "ML-DSA-87",
            Self::SlhDsaSha2_256s => "SLH-DSA-SHA2-256s",
        }
    }

    /// Whether `signature` is a valid signature by `public_key` over
    /// `message` with the context string `context`. A key or signature of
    /// the wrong length is simply not valid.
    #[must_use]
    pub fn verify(
        self,
        public_key: &[u8],
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> bool {
        match self {
            Self::MlDsa87 => verify_ml_dsa_87(public_key, message, context, signature),
            Self::SlhDsaSha2_256s => verify_slh_dsa(public_key, message, context, signature),
        }
    }
}

fn verify_ml_dsa_87(public_key: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa87, Signature, VerifyingKey};
    let (Ok(key), Ok(sig)) = (
        EncodedVerifyingKey::<MlDsa87>::try_from(public_key),
        EncodedSignature::<MlDsa87>::try_from(signature),
    ) else {
        return false;
    };
    Signature::<MlDsa87>::decode(&sig).is_some_and(|sig| {
        VerifyingKey::<MlDsa87>::decode(&key).verify_with_context(message, context, &sig)
    })
}

fn verify_slh_dsa(public_key: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
    use slh_dsa::{Sha2_256s, Signature, VerifyingKey};
    let (Ok(key), Ok(sig)) = (
        VerifyingKey::<Sha2_256s>::try_from(public_key),
        Signature::<Sha2_256s>::try_from(signature),
    ) else {
        return false;
    };
    key.try_verify_with_context(message, context, &sig).is_ok()
}

/// A digest algorithm: SHA-256 or stronger, or SHA-3 ("One list of
/// algorithms, everywhere").
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum DigestAlgorithm {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
    /// SHA3-256.
    Sha3_256,
    /// SHA3-384.
    Sha3_384,
    /// SHA3-512.
    Sha3_512,
}

impl DigestAlgorithm {
    /// Every digest this build knows.
    pub const ALL: [Self; 6] = [
        Self::Sha256,
        Self::Sha384,
        Self::Sha512,
        Self::Sha3_256,
        Self::Sha3_384,
        Self::Sha3_512,
    ];

    /// The digest an `AlgorithmIdentifier` names: one of these, with its
    /// parameters absent.
    #[must_use]
    pub fn from_identifier(id: &AlgorithmIdentifier) -> Option<Self> {
        if id.parameters.is_some() {
            return None;
        }
        Self::ALL.into_iter().find(|a| a.oid() == id.algorithm)
    }

    /// The digest an `AlgorithmIdentifier` in a CMS or RFC 3161 structure
    /// names, read as a verifier reads it: as [`Self::from_identifier`],
    /// and a SHA-2 digest with NULL parameters too, as RFC 5754 asks
    /// (`openssl ts -query` writes them). SHA-3 takes no parameters
    /// (RFC 8702), and no other parameters are accepted.
    /// Lysis's own formats never use it: they take parameters absent only.
    #[must_use]
    pub(crate) fn from_cms_identifier(id: &AlgorithmIdentifier) -> Option<Self> {
        let null = id
            .parameters
            .as_ref()
            .is_some_and(|p| der::Tagged::tag(p) == der::Tag::Null && p.value().is_empty());
        if !null {
            return Self::from_identifier(id);
        }
        Self::ALL
            .into_iter()
            .find(|a| a.oid() == id.algorithm)
            .filter(|a| a.is_sha2())
    }

    /// Whether it is one of SHA-2's.
    #[must_use]
    pub const fn is_sha2(self) -> bool {
        matches!(self, Self::Sha256 | Self::Sha384 | Self::Sha512)
    }

    /// Its OID.
    #[must_use]
    pub const fn oid(self) -> ObjectIdentifier {
        match self {
            Self::Sha256 => oids::ID_SHA256,
            Self::Sha384 => oids::ID_SHA384,
            Self::Sha512 => oids::ID_SHA512,
            Self::Sha3_256 => oids::ID_SHA3_256,
            Self::Sha3_384 => oids::ID_SHA3_384,
            Self::Sha3_512 => oids::ID_SHA3_512,
        }
    }

    /// Its `AlgorithmIdentifier`, parameters absent.
    #[must_use]
    pub const fn identifier(self) -> AlgorithmIdentifier {
        AlgorithmIdentifier {
            algorithm: self.oid(),
            parameters: None,
        }
    }

    /// The length of its output, in octets.
    #[must_use]
    pub const fn output_len(self) -> usize {
        match self {
            Self::Sha256 | Self::Sha3_256 => 32,
            Self::Sha384 | Self::Sha3_384 => 48,
            Self::Sha512 | Self::Sha3_512 => 64,
        }
    }

    /// A hasher to feed in pieces.
    #[must_use]
    pub fn hasher(self) -> Hasher {
        Hasher(match self {
            Self::Sha256 => State::Sha256(sha2::Sha256::new()),
            Self::Sha384 => State::Sha384(sha2::Sha384::new()),
            Self::Sha512 => State::Sha512(sha2::Sha512::new()),
            Self::Sha3_256 => State::Sha3_256(sha3::Sha3_256::new()),
            Self::Sha3_384 => State::Sha3_384(sha3::Sha3_384::new()),
            Self::Sha3_512 => State::Sha3_512(sha3::Sha3_512::new()),
        })
    }

    /// The digest of `data`.
    #[must_use]
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        let mut h = self.hasher();
        h.update(data);
        h.finalize()
    }
}

/// A digest being computed.
pub struct Hasher(State);

enum State {
    Sha256(sha2::Sha256),
    Sha384(sha2::Sha384),
    Sha512(sha2::Sha512),
    Sha3_256(sha3::Sha3_256),
    Sha3_384(sha3::Sha3_384),
    Sha3_512(sha3::Sha3_512),
}

impl Hasher {
    /// Feed `data`.
    pub fn update(&mut self, data: &[u8]) {
        match &mut self.0 {
            State::Sha256(h) => h.update(data),
            State::Sha384(h) => h.update(data),
            State::Sha512(h) => h.update(data),
            State::Sha3_256(h) => h.update(data),
            State::Sha3_384(h) => h.update(data),
            State::Sha3_512(h) => h.update(data),
        }
    }

    /// The digest.
    #[must_use]
    pub fn finalize(self) -> Vec<u8> {
        match self.0 {
            State::Sha256(h) => h.finalize().to_vec(),
            State::Sha384(h) => h.finalize().to_vec(),
            State::Sha512(h) => h.finalize().to_vec(),
            State::Sha3_256(h) => h.finalize().to_vec(),
            State::Sha3_384(h) => h.finalize().to_vec(),
            State::Sha3_512(h) => h.finalize().to_vec(),
        }
    }
}

/// SHA-256 of `data`, as the policy's distrust list names certificates and
/// keys.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    sha2::Sha256::digest(data).into()
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use der::{Any, Tag};

    #[test]
    fn names_round_trip() {
        for a in SignatureAlgorithm::ALL {
            assert_eq!(SignatureAlgorithm::from_oid(&a.oid()), Some(a));
            assert_eq!(
                SignatureAlgorithm::from_identifier(&a.identifier()),
                Some(a)
            );
            assert!(!a.name().is_empty());
            assert!(a.public_key_len() > 0);
        }
        let with_params = AlgorithmIdentifier {
            algorithm: oids::ID_ML_DSA_87,
            parameters: Some(Any::new(Tag::Null, Vec::new()).unwrap()),
        };
        assert_eq!(SignatureAlgorithm::from_identifier(&with_params), None);
        assert_eq!(SignatureAlgorithm::from_oid(&oids::ID_SHA256), None);
        for d in DigestAlgorithm::ALL {
            assert_eq!(DigestAlgorithm::from_identifier(&d.identifier()), Some(d));
            assert_eq!(d.digest(b"x").len(), d.output_len());
        }
        let d_params = AlgorithmIdentifier {
            algorithm: oids::ID_SHA256,
            parameters: Some(Any::new(Tag::Null, Vec::new()).unwrap()),
        };
        assert_eq!(DigestAlgorithm::from_identifier(&d_params), None);
        // RFC 5754: a verifier takes NULL for SHA-2, and RFC 8702 none for
        // SHA-3; no other parameters.
        for d in DigestAlgorithm::ALL {
            let null = AlgorithmIdentifier {
                algorithm: d.oid(),
                parameters: Some(Any::new(Tag::Null, Vec::new()).unwrap()),
            };
            let want = d.is_sha2().then_some(d);
            assert_eq!(DigestAlgorithm::from_cms_identifier(&null), want, "{d:?}");
            assert_eq!(
                DigestAlgorithm::from_cms_identifier(&d.identifier()),
                Some(d)
            );
        }
        let octets = AlgorithmIdentifier {
            algorithm: oids::ID_SHA512,
            parameters: Some(Any::new(Tag::OctetString, Vec::new()).unwrap()),
        };
        assert_eq!(DigestAlgorithm::from_cms_identifier(&octets), None);
        // A NULL holds nothing; der doesn't check that, so this does.
        let full = AlgorithmIdentifier {
            algorithm: oids::ID_SHA512,
            parameters: Some(Any::new(Tag::Null, vec![0]).unwrap()),
        };
        assert_eq!(DigestAlgorithm::from_cms_identifier(&full), None);
        let unknown = AlgorithmIdentifier {
            algorithm: oids::ID_ML_DSA_87,
            parameters: Some(Any::new(Tag::Null, Vec::new()).unwrap()),
        };
        assert_eq!(DigestAlgorithm::from_cms_identifier(&unknown), None);
        assert_eq!(
            DigestAlgorithm::from_identifier(&SignatureAlgorithm::MlDsa87.identifier()),
            None
        );
        assert_eq!(sha256(b"").len(), 32);
    }

    #[test]
    fn wrong_lengths_never_verify() {
        for a in SignatureAlgorithm::ALL {
            assert!(!a.verify(&[0; 3], b"m", b"", &[0; 3]));
            assert!(!a.verify(&vec![0; a.public_key_len()], b"m", b"", &[0; 3]));
        }
    }
}
