//! The hash algorithms an archive can use.

use der::asn1::ObjectIdentifier;
use hmac::SimpleHmac;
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
        if Self::ALL.into_iter().any(|h| h.hmac_oid() == id.algorithm) {
            return crate::error::format_err(format!(
                "a keyed digest ({}) stands where a plain one belongs",
                id.algorithm
            ));
        }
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

    /// The object identifier of HMAC with this hash: `id-hmacWithSHA256`,
    /// `-384` and `-512` (RFC 8018), or `id-hmacWithSHA3-256`, `-384` and
    /// `-512` (NIST, under `2.16.840.1.101.3.4.2`).
    #[must_use]
    pub const fn hmac_oid(self) -> ObjectIdentifier {
        match self {
            Self::Sha2_256 => ObjectIdentifier::new_unwrap("1.2.840.113549.2.9"),
            Self::Sha2_384 => ObjectIdentifier::new_unwrap("1.2.840.113549.2.10"),
            Self::Sha2_512 => ObjectIdentifier::new_unwrap("1.2.840.113549.2.11"),
            Self::Sha3_256 => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.14"),
            Self::Sha3_384 => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.15"),
            Self::Sha3_512 => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.16"),
        }
    }

    /// The `AlgorithmIdentifier` of HMAC with this hash, parameters absent:
    /// what a keyed digest names.
    #[must_use]
    pub fn hmac_identifier(self) -> AlgorithmIdentifier {
        AlgorithmIdentifier {
            algorithm: self.hmac_oid(),
            parameters: None,
        }
    }

    /// The hash whose HMAC an `AlgorithmIdentifier` names, if it names one.
    #[must_use]
    pub fn from_hmac_identifier(id: &AlgorithmIdentifier) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|h| h.hmac_oid() == id.algorithm && id.parameters.is_none())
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
    /// HMAC with one of the hashes, for keyed digests.
    Keyed(Box<Keyed>),
}

/// An HMAC in progress, keyed with an epoch's index key.
#[derive(Clone)]
pub enum Keyed {
    /// HMAC-SHA-2-256.
    Sha2_256(SimpleHmac<sha2::Sha256>),
    /// HMAC-SHA-2-384.
    Sha2_384(SimpleHmac<sha2::Sha384>),
    /// HMAC-SHA-2-512.
    Sha2_512(SimpleHmac<sha2::Sha512>),
    /// HMAC-SHA-3-256.
    Sha3_256(SimpleHmac<sha3::Sha3_256>),
    /// HMAC-SHA-3-384.
    Sha3_384(SimpleHmac<sha3::Sha3_384>),
    /// HMAC-SHA-3-512.
    Sha3_512(SimpleHmac<sha3::Sha3_512>),
}

impl std::fmt::Debug for Keyed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Keyed(..)")
    }
}

macro_rules! keyed {
    ($v:ident, $key:expr) => {
        Keyed::$v(
            <SimpleHmac<_> as hmac::KeyInit>::new_from_slice($key)
                .expect("HMAC takes a key of any length"),
        )
    };
}

impl Keyed {
    fn new(hash: HashAlgorithm, key: &[u8]) -> Self {
        match hash {
            HashAlgorithm::Sha2_256 => keyed!(Sha2_256, key),
            HashAlgorithm::Sha2_384 => keyed!(Sha2_384, key),
            HashAlgorithm::Sha2_512 => keyed!(Sha2_512, key),
            HashAlgorithm::Sha3_256 => keyed!(Sha3_256, key),
            HashAlgorithm::Sha3_384 => keyed!(Sha3_384, key),
            HashAlgorithm::Sha3_512 => keyed!(Sha3_512, key),
        }
    }

    fn update(&mut self, data: &[u8]) {
        use hmac::Mac as _;
        match self {
            Self::Sha2_256(m) => m.update(data),
            Self::Sha2_384(m) => m.update(data),
            Self::Sha2_512(m) => m.update(data),
            Self::Sha3_256(m) => m.update(data),
            Self::Sha3_384(m) => m.update(data),
            Self::Sha3_512(m) => m.update(data),
        }
    }

    fn finalize(self) -> Vec<u8> {
        use hmac::Mac as _;
        match self {
            Self::Sha2_256(m) => m.finalize().as_bytes().to_vec(),
            Self::Sha2_384(m) => m.finalize().as_bytes().to_vec(),
            Self::Sha2_512(m) => m.finalize().as_bytes().to_vec(),
            Self::Sha3_256(m) => m.finalize().as_bytes().to_vec(),
            Self::Sha3_384(m) => m.finalize().as_bytes().to_vec(),
            Self::Sha3_512(m) => m.finalize().as_bytes().to_vec(),
        }
    }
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
            Self::Keyed(k) => k.update(data),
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
            Self::Keyed(k) => k.finalize(),
        }
    }
}

/// How the digests of contents and blobs are made: plainly, with any
/// supported hash, or keyed, as HMAC with an encrypted epoch's hash and
/// index key. Structure digests (the header's, the trailer's, the
/// associated data's) are always plain.
#[derive(Clone)]
pub enum Digester {
    /// A plain hash.
    Plain(HashAlgorithm),
    /// HMAC with the hash, under the epoch's index key.
    Keyed(HashAlgorithm, DigestKey),
}

/// A keyed digester's key. Nothing outside this module can read it.
#[derive(Clone)]
pub struct DigestKey(std::sync::Arc<zeroize::Zeroizing<Vec<u8>>>);

impl std::fmt::Debug for Digester {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Plain(h) => write!(f, "Plain({h:?})"),
            Self::Keyed(h, _) => write!(f, "Keyed({h:?})"),
        }
    }
}

impl PartialEq for Digester {
    /// Two digesters are equal when they make the same digests; keyed ones
    /// compare their keys in constant time.
    fn eq(&self, other: &Self) -> bool {
        use subtle::ConstantTimeEq as _;
        match (self, other) {
            (Self::Plain(a), Self::Plain(b)) => a == b,
            (Self::Keyed(a, k), Self::Keyed(b, l)) => a == b && bool::from(k.0.ct_eq(&l.0)),
            _ => false,
        }
    }
}

impl Eq for Digester {}

impl Digester {
    /// A keyed digester: HMAC with `hash` under `key`.
    #[must_use]
    pub fn keyed(hash: HashAlgorithm, key: &[u8]) -> Self {
        Self::Keyed(
            hash,
            DigestKey(std::sync::Arc::new(zeroize::Zeroizing::new(key.to_vec()))),
        )
    }

    /// The hash underneath.
    #[must_use]
    pub fn hash(&self) -> HashAlgorithm {
        match self {
            Self::Plain(h) | Self::Keyed(h, _) => *h,
        }
    }

    /// Whether its digests are keyed.
    #[must_use]
    pub fn is_keyed(&self) -> bool {
        matches!(self, Self::Keyed(..))
    }

    /// What its digests name.
    #[must_use]
    pub fn identifier(&self) -> AlgorithmIdentifier {
        match self {
            Self::Plain(h) => h.identifier(),
            Self::Keyed(h, _) => h.hmac_identifier(),
        }
    }

    /// A fresh incremental hasher or HMAC.
    #[must_use]
    pub fn hasher(&self) -> Hasher {
        match self {
            Self::Plain(h) => h.hasher(),
            Self::Keyed(h, key) => Hasher::Keyed(Box::new(Keyed::new(*h, &key.0))),
        }
    }

    /// The digest of `data`.
    #[must_use]
    pub fn digest(&self, data: &[u8]) -> crate::format::Digest {
        let mut h = self.hasher();
        h.update(data);
        self.wrap(h.finalize())
    }

    /// Digest octets this digester made, as a `Digest`.
    ///
    /// # Panics
    /// Never: digests are at most 64 octets.
    #[must_use]
    pub fn wrap(&self, bytes: Vec<u8>) -> crate::format::Digest {
        crate::format::Digest {
            algorithm: self.identifier(),
            digest: der::asn1::OctetString::new(bytes).expect("a digest fits an OCTET STRING"),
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

    #[test]
    fn keyed_digests_name_hmac_and_stay_out_of_plain_places() {
        for h in HashAlgorithm::ALL {
            let id = h.hmac_identifier();
            assert_eq!(HashAlgorithm::from_hmac_identifier(&id), Some(h));
            assert!(HashAlgorithm::from_identifier(&id).is_err());
            let with_params = AlgorithmIdentifier {
                parameters: Some(der::Any::null()),
                ..id
            };
            assert_eq!(HashAlgorithm::from_hmac_identifier(&with_params), None);
            assert_eq!(HashAlgorithm::from_hmac_identifier(&h.identifier()), None);
            let k = Digester::keyed(h, b"key");
            assert!(k.is_keyed());
            assert_eq!(k.hash(), h);
            assert_eq!(k.digest(b"x").bytes().len(), h.output_len());
            assert_ne!(k.digest(b"x"), Digester::Plain(h).digest(b"x"));
        }
        let h = HashAlgorithm::Sha2_256;
        assert_eq!(Digester::keyed(h, b"a"), Digester::keyed(h, b"a"));
        assert_ne!(Digester::keyed(h, b"a"), Digester::keyed(h, b"b"));
        assert_ne!(
            Digester::keyed(h, b"a"),
            Digester::keyed(HashAlgorithm::Sha2_512, b"a")
        );
        assert_ne!(Digester::keyed(h, b"a"), Digester::Plain(h));
        assert!(!format!("{:?}", Digester::keyed(h, b"secret")).contains("secret"));
    }
}
