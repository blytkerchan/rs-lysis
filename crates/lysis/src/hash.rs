//! The hash algorithms an archive can use.

use der::asn1::ObjectIdentifier;
use sha2::Digest as _;

use crate::format::AlgorithmIdentifier;

/// A hash algorithm, named in the archive by its standard OID.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum HashAlgorithm {
    /// SHA-2-256, the default.
    #[default]
    Sha2_256,
    /// SHA-2-384.
    Sha2_384,
    /// SHA-2-512.
    Sha2_512,
    /// SHA-3-256.
    Sha3_256,
    /// SHA-3-384.
    Sha3_384,
    /// SHA-3-512.
    Sha3_512,
}

/// NIST hash algorithm arc, 2.16.840.1.101.3.4.2.
const fn nist_hash(n: u32) -> ObjectIdentifier {
    match n {
        1 => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1"),
        2 => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2"),
        3 => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3"),
        8 => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.8"),
        9 => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.9"),
        _ => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.10"),
    }
}

impl HashAlgorithm {
    /// Every supported algorithm.
    pub const ALL: [Self; 6] = [
        Self::Sha2_256,
        Self::Sha2_384,
        Self::Sha2_512,
        Self::Sha3_256,
        Self::Sha3_384,
        Self::Sha3_512,
    ];

    /// The algorithm's standard object identifier.
    #[must_use]
    pub const fn oid(self) -> ObjectIdentifier {
        match self {
            Self::Sha2_256 => nist_hash(1),
            Self::Sha2_384 => nist_hash(2),
            Self::Sha2_512 => nist_hash(3),
            Self::Sha3_256 => nist_hash(8),
            Self::Sha3_384 => nist_hash(9),
            Self::Sha3_512 => nist_hash(10),
        }
    }

    /// The name `--hash` and the config file use, e.g. `sha2-256`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha2_256 => "sha2-256",
            Self::Sha2_384 => "sha2-384",
            Self::Sha2_512 => "sha2-512",
            Self::Sha3_256 => "sha3-256",
            Self::Sha3_384 => "sha3-384",
            Self::Sha3_512 => "sha3-512",
        }
    }

    /// The algorithm with this name.
    ///
    /// # Errors
    /// `Usage` for an unknown name.
    pub fn by_name(s: &str) -> crate::Result<Self> {
        Self::ALL
            .into_iter()
            .find(|h| h.name() == s)
            .ok_or_else(|| crate::Error::Usage(format!("unknown hash {s:?}")))
    }

    /// The algorithm for an object identifier, if Lysis knows it.
    #[must_use]
    pub fn from_oid(oid: &ObjectIdentifier) -> Option<Self> {
        Self::ALL.into_iter().find(|h| h.oid() == *oid)
    }

    /// The algorithm named by an `AlgorithmIdentifier`. Parameters must be
    /// absent for SHA-2 and SHA-3 (RFC 5754, RFC 8702); a NULL is rejected so
    /// that each hash has exactly one encoding.
    ///
    /// # Errors
    /// `Unsupported` for an unknown OID, `Format` when parameters are present.
    pub fn from_identifier(id: &AlgorithmIdentifier) -> crate::Result<Self> {
        let hash = Self::from_oid(&id.algorithm)
            .ok_or_else(|| crate::Error::Unsupported(format!("hash algorithm {}", id.algorithm)))?;
        if id.parameters.is_some() {
            return crate::error::format_err(format!(
                "hash algorithm {} must have its parameters absent",
                id.algorithm
            ));
        }
        Ok(hash)
    }

    /// The `AlgorithmIdentifier` for this hash, with parameters absent.
    #[must_use]
    pub fn identifier(self) -> AlgorithmIdentifier {
        AlgorithmIdentifier {
            algorithm: self.oid(),
            parameters: None,
        }
    }

    /// Output length in octets.
    #[must_use]
    pub const fn output_len(self) -> usize {
        match self {
            Self::Sha2_256 | Self::Sha3_256 => 32,
            Self::Sha2_384 | Self::Sha3_384 => 48,
            Self::Sha2_512 | Self::Sha3_512 => 64,
        }
    }

    /// A fresh incremental hasher.
    #[must_use]
    pub fn hasher(self) -> Hasher {
        match self {
            Self::Sha2_256 => Hasher::Sha2_256(sha2::Sha256::new()),
            Self::Sha2_384 => Hasher::Sha2_384(sha2::Sha384::new()),
            Self::Sha2_512 => Hasher::Sha2_512(sha2::Sha512::new()),
            Self::Sha3_256 => Hasher::Sha3_256(sha3::Sha3_256::new()),
            Self::Sha3_384 => Hasher::Sha3_384(sha3::Sha3_384::new()),
            Self::Sha3_512 => Hasher::Sha3_512(sha3::Sha3_512::new()),
        }
    }

    /// Hash a byte slice in one go.
    #[must_use]
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        let mut h = self.hasher();
        h.update(data);
        h.finalize()
    }
}

/// An incremental hasher for one of the supported algorithms.
#[derive(Clone, Debug)]
pub enum Hasher {
    /// SHA-2-256.
    Sha2_256(sha2::Sha256),
    /// SHA-2-384.
    Sha2_384(sha2::Sha384),
    /// SHA-2-512.
    Sha2_512(sha2::Sha512),
    /// SHA-3-256.
    Sha3_256(sha3::Sha3_256),
    /// SHA-3-384.
    Sha3_384(sha3::Sha3_384),
    /// SHA-3-512.
    Sha3_512(sha3::Sha3_512),
}

impl Hasher {
    /// Feed more bytes.
    pub fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha2_256(h) => h.update(data),
            Self::Sha2_384(h) => h.update(data),
            Self::Sha2_512(h) => h.update(data),
            Self::Sha3_256(h) => h.update(data),
            Self::Sha3_384(h) => h.update(data),
            Self::Sha3_512(h) => h.update(data),
        }
    }

    /// Finish and return the digest.
    #[must_use]
    pub fn finalize(self) -> Vec<u8> {
        match self {
            Self::Sha2_256(h) => h.finalize().to_vec(),
            Self::Sha2_384(h) => h.finalize().to_vec(),
            Self::Sha2_512(h) => h.finalize().to_vec(),
            Self::Sha3_256(h) => h.finalize().to_vec(),
            Self::Sha3_384(h) => h.finalize().to_vec(),
            Self::Sha3_512(h) => h.finalize().to_vec(),
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip() {
        for h in HashAlgorithm::ALL {
            assert_eq!(HashAlgorithm::by_name(h.name()).expect("known"), h);
        }
        assert!(HashAlgorithm::by_name("md5").is_err());
    }

    #[test]
    fn oids_round_trip() {
        for h in HashAlgorithm::ALL {
            assert_eq!(HashAlgorithm::from_oid(&h.oid()), Some(h));
        }
    }

    #[test]
    fn output_lengths_match_the_digests() {
        for h in HashAlgorithm::ALL {
            assert_eq!(h.digest(b"lysis").len(), h.output_len());
        }
    }

    #[test]
    fn sha2_256_matches_the_known_answer() {
        // FIPS 180-2 example "abc".
        let d = HashAlgorithm::Sha2_256.digest(b"abc");
        assert_eq!(
            d[..4],
            [0xba, 0x78, 0x16, 0xbf],
            "SHA-256(abc) starts with ba7816bf"
        );
    }

    #[test]
    fn sha3_256_matches_the_known_answer() {
        // FIPS 202 example "abc": 3a985da7...
        let d = HashAlgorithm::Sha3_256.digest(b"abc");
        assert_eq!(d[..4], [0x3a, 0x98, 0x5d, 0xa7]);
    }

    #[test]
    fn parameters_must_be_absent() {
        let mut id = HashAlgorithm::Sha2_256.identifier();
        assert!(HashAlgorithm::from_identifier(&id).is_ok());
        id.parameters = Some(der::Any::from(der::asn1::Null));
        assert!(matches!(
            HashAlgorithm::from_identifier(&id),
            Err(crate::Error::Format(_))
        ));
    }

    #[test]
    fn unknown_hashes_are_unsupported() {
        let id = AlgorithmIdentifier {
            algorithm: ObjectIdentifier::new_unwrap("1.2.3.4"),
            parameters: None,
        };
        assert!(matches!(
            HashAlgorithm::from_identifier(&id),
            Err(crate::Error::Unsupported(_))
        ));
    }
}
