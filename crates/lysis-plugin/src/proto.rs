//! The messages of interface version 1, and the checks of the ranges that
//! DER alone doesn't enforce.

use der::asn1::{Null, ObjectIdentifier, OctetString};
use der::{Choice, Sequence};

use crate::error::{Error, Result};

/// The interface version this crate speaks.
pub const INTERFACE_VERSION: u64 = 1;
/// The largest chunk of data in one message.
pub const MAX_CHUNK: usize = 1 << 20;
/// The largest `params`.
pub const MAX_PARAMS: usize = 1024;
/// The longest `failed` message.
pub const MAX_FAILURE: usize = 1024;
/// The longest stream name in `takes`.
pub const MAX_NAME: usize = 4096;
/// The most of a stream's first octets in `takes`.
pub const MAX_HEAD: usize = 65_536;
/// The longest `impl`.
pub const MAX_IMPL: usize = 128;
/// The most interface versions in a host's hello.
pub const MAX_VERSIONS: usize = 8;
/// The most transforms one plugin offers.
pub const MAX_OFFERS: usize = 256;
/// The most format versions one transform reads.
pub const MAX_READS: usize = 64;

/// The host's first message.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct HostHello {
    /// The interface versions the host speaks.
    pub versions: Vec<u64>,
}

impl HostHello {
    /// The hello of a host that speaks [`INTERFACE_VERSION`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            versions: vec![INTERFACE_VERSION],
        }
    }

    /// Check the ranges.
    ///
    /// # Errors
    /// A protocol error naming what is out of range.
    pub fn check(&self) -> Result<()> {
        if self.versions.is_empty() || self.versions.len() > MAX_VERSIONS {
            return Err(Error::protocol(format!(
                "a host hello with {} interface versions",
                self.versions.len()
            )));
        }
        if self.versions.contains(&0) {
            return Err(Error::protocol("a host hello with interface version 0"));
        }
        Ok(())
    }
}

impl Default for HostHello {
    fn default() -> Self {
        Self::new()
    }
}

/// One transform a plugin offers.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct Offer {
    /// Its id, in its plugin's codec or prep arc.
    pub id: ObjectIdentifier,
    /// The format version a forward writes.
    pub writes: u64,
    /// The format versions an inverse reads.
    pub reads: Vec<u64>,
    /// The most output over input, if bounded.
    #[asn1(optional = "true")]
    pub max_expansion: Option<u64>,
}

impl Offer {
    /// Whether an inverse reads `format_version`.
    #[must_use]
    pub fn reads(&self, format_version: u64) -> bool {
        self.reads.contains(&format_version)
    }
}

/// The plugin's answer to the host's hello.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct PluginHello {
    /// The interface version it speaks, one of the host's.
    pub version: u64,
    /// Its name and version and those of the library it wraps.
    pub implementation: String,
    /// What it offers.
    pub offers: Vec<Offer>,
}

/// Whether `s` is 1 to [`MAX_IMPL`] octets of printable ASCII, as an `impl`
/// must be.
#[must_use]
pub fn good_impl(s: &str) -> bool {
    (1..=MAX_IMPL).contains(&s.len()) && s.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

impl PluginHello {
    /// Check the hello against the versions the host offered.
    ///
    /// # Errors
    /// A protocol error naming the first problem.
    pub fn check(&self, host: &HostHello) -> Result<()> {
        if !host.versions.contains(&self.version) {
            return Err(Error::protocol(format!(
                "the plugin speaks interface version {}, which the host doesn't",
                self.version
            )));
        }
        if !good_impl(&self.implementation) {
            return Err(Error::protocol(format!(
                "the plugin's impl must be 1 to {MAX_IMPL} octets of printable ASCII"
            )));
        }
        if self.offers.is_empty() {
            return Err(Error::protocol("the plugin offers nothing"));
        }
        if self.offers.len() > MAX_OFFERS {
            return Err(Error::protocol(format!(
                "the plugin offers {} transforms, more than {MAX_OFFERS}",
                self.offers.len()
            )));
        }
        let mut seen = std::collections::BTreeSet::new();
        for o in &self.offers {
            if !seen.insert(o.id.as_bytes()) {
                return Err(Error::protocol(format!("the plugin offers {} twice", o.id)));
            }
            if o.writes == 0
                || o.reads.is_empty()
                || o.reads.len() > MAX_READS
                || o.reads.contains(&0)
            {
                return Err(Error::protocol(format!(
                    "the plugin's format versions for {} are out of range",
                    o.id
                )));
            }
            if !o.reads(o.writes) {
                return Err(Error::protocol(format!(
                    "the plugin doesn't read the format of {} that it writes",
                    o.id
                )));
            }
            if o.max_expansion == Some(0) {
                return Err(Error::protocol(format!(
                    "the plugin's expansion bound for {} is 0",
                    o.id
                )));
            }
        }
        Ok(())
    }

    /// What it offers for `id`.
    #[must_use]
    pub fn offer(&self, id: &ObjectIdentifier) -> Option<&Offer> {
        self.offers.iter().find(|o| &o.id == id)
    }
}

/// `takes`: does a prep step take this stream?
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct Takes {
    /// The prep step.
    pub id: ObjectIdentifier,
    /// The stream's name: the name of the file it was read from.
    pub name: String,
    /// The stream's first octets.
    pub head: OctetString,
}

/// `memory`: how much memory does undoing this need?
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct Memory {
    /// The transform.
    pub id: ObjectIdentifier,
    /// The format version the data was written in.
    pub format_version: u64,
    /// The params recorded with it.
    pub params: OctetString,
}

/// `forward`: prep a stream, or compress it.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct Forward {
    /// The transform.
    pub id: ObjectIdentifier,
    /// Exactly how many octets of input follow.
    pub input_size: u64,
    /// The most output the host takes.
    pub output_limit: u64,
}

/// `inverse`: undo a prep step, or decompress.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct Inverse {
    /// The transform.
    pub id: ObjectIdentifier,
    /// The format version the data was written in.
    pub format_version: u64,
    /// The params recorded with it.
    pub params: OctetString,
    /// Exactly how many octets of input follow.
    pub input_size: u64,
    /// Exactly how many octets of output the host expects.
    pub output_size: u64,
}

/// A request from the host.
#[derive(Clone, Debug, Eq, PartialEq, Choice)]
#[asn1(tag_mode = "IMPLICIT")]
pub enum Request {
    /// See [`Takes`].
    #[asn1(context_specific = "0", constructed = "true")]
    Takes(Takes),
    /// See [`Memory`].
    #[asn1(context_specific = "1", constructed = "true")]
    Memory(Memory),
    /// See [`Forward`].
    #[asn1(context_specific = "2", constructed = "true")]
    Forward(Forward),
    /// See [`Inverse`].
    #[asn1(context_specific = "3", constructed = "true")]
    Inverse(Inverse),
    /// No more requests: exit.
    #[asn1(context_specific = "4")]
    Bye(Null),
}

impl Request {
    /// Check the ranges.
    ///
    /// # Errors
    /// A protocol error naming what is out of range.
    pub fn check(&self) -> Result<()> {
        let (params, fv) = match self {
            Self::Takes(t) => {
                if t.name.len() > MAX_NAME || t.head.as_bytes().len() > MAX_HEAD {
                    return Err(Error::protocol("a takes request past its size limits"));
                }
                return Ok(());
            }
            Self::Memory(m) => (&m.params, m.format_version),
            Self::Inverse(i) => (&i.params, i.format_version),
            Self::Forward(_) | Self::Bye(_) => return Ok(()),
        };
        if params.as_bytes().len() > MAX_PARAMS {
            return Err(Error::protocol(format!(
                "params of more than {MAX_PARAMS} octets"
            )));
        }
        if fv == 0 {
            return Err(Error::protocol("format version 0"));
        }
        Ok(())
    }
}

/// Data that follows a forward or inverse request, or its answer.
#[derive(Clone, Debug, Eq, PartialEq, Choice)]
#[asn1(tag_mode = "IMPLICIT")]
pub enum Data {
    /// Some of the data.
    #[asn1(context_specific = "0")]
    Chunk(OctetString),
    /// No more data.
    #[asn1(context_specific = "1")]
    End(Null),
    /// The sender gives up on this request.
    #[asn1(context_specific = "2")]
    Failed(String),
}

impl Data {
    /// Check the ranges.
    ///
    /// # Errors
    /// A protocol error naming what is out of range.
    pub fn check(&self) -> Result<()> {
        match self {
            Self::Chunk(c) if c.as_bytes().is_empty() || c.as_bytes().len() > MAX_CHUNK => Err(
                Error::protocol(format!("a chunk of {} octets", c.as_bytes().len())),
            ),
            Self::Failed(m) if m.len() > MAX_FAILURE => Err(Error::protocol(format!(
                "a failure message of more than {MAX_FAILURE} octets"
            ))),
            _ => Ok(()),
        }
    }
}

/// The plugin's answer to a request.
#[derive(Clone, Debug, Eq, PartialEq, Choice)]
#[asn1(tag_mode = "IMPLICIT")]
pub enum Answer {
    /// To `takes`.
    #[asn1(context_specific = "0")]
    Takes(bool),
    /// To `memory`: octets.
    #[asn1(context_specific = "1")]
    Memory(u64),
    /// To `forward` or `inverse`: output follows; for a forward, the params
    /// to record.
    #[asn1(context_specific = "2")]
    Start(OctetString),
    /// To `forward`: the plugin doesn't take this input.
    #[asn1(context_specific = "3")]
    Declined(Null),
    /// The plugin can't answer this request.
    #[asn1(context_specific = "4")]
    Failed(String),
}

impl Answer {
    /// The answer's name, for errors.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Takes(_) => "takes",
            Self::Memory(_) => "memory",
            Self::Start(_) => "start",
            Self::Declined(_) => "declined",
            Self::Failed(_) => "failed",
        }
    }

    /// Check the ranges.
    ///
    /// # Errors
    /// A protocol error naming what is out of range.
    pub fn check(&self) -> Result<()> {
        match self {
            Self::Start(p) if p.as_bytes().len() > MAX_PARAMS => Err(Error::protocol(format!(
                "params of more than {MAX_PARAMS} octets"
            ))),
            Self::Failed(m) if m.len() > MAX_FAILURE => Err(Error::protocol(format!(
                "a failure message of more than {MAX_FAILURE} octets"
            ))),
            _ => Ok(()),
        }
    }
}

/// What a forward gave.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Forwarded {
    /// The plugin doesn't take this input.
    Declined,
    /// The output and the params to record with it.
    Output {
        /// The params, at most [`MAX_PARAMS`] octets.
        params: Vec<u8>,
        /// The output.
        data: Vec<u8>,
    },
}

/// `msg` cut to at most `max` octets on a character boundary.
#[must_use]
pub fn truncate(msg: &str, max: usize) -> String {
    let mut end = msg.len().min(max);
    while !msg.is_char_boundary(end) {
        end -= 1;
    }
    msg[..end].to_owned()
}

/// An octet string from `bytes`.
///
/// # Errors
/// A protocol error when DER can't hold that many octets.
pub fn octets(bytes: &[u8]) -> Result<OctetString> {
    OctetString::new(bytes).map_err(|e| Error::protocol(format!("{} octets: {e}", bytes.len())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use der::{Decode, Encode};

    const X: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.49974.1.0.1.2.99.1.1");
    const Y: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.49974.1.0.1.2.99.2.1");

    fn offer(id: ObjectIdentifier) -> Offer {
        Offer {
            id,
            writes: 1,
            reads: vec![1, 2],
            max_expansion: Some(1),
        }
    }

    fn hello() -> PluginHello {
        PluginHello {
            version: 1,
            implementation: "p 1".into(),
            offers: vec![offer(X), offer(Y)],
        }
    }

    #[test]
    fn every_message_round_trips_with_its_tags() {
        let reqs = [
            Request::Takes(Takes {
                id: Y,
                name: "a.zip".into(),
                head: octets(b"PK").expect("o"),
            }),
            Request::Memory(Memory {
                id: X,
                format_version: 1,
                params: octets(b"p").expect("o"),
            }),
            Request::Forward(Forward {
                id: X,
                input_size: 3,
                output_limit: 9,
            }),
            Request::Inverse(Inverse {
                id: X,
                format_version: 2,
                params: octets(b"").expect("o"),
                input_size: 1,
                output_size: 2,
            }),
            Request::Bye(Null),
        ];
        for (tag, r) in [0xa0u8, 0xa1, 0xa2, 0xa3, 0x84].into_iter().zip(reqs) {
            let der = r.to_der().expect("der");
            assert_eq!(der[0], tag);
            assert_eq!(Request::from_der(&der).expect("decode"), r);
            r.check().expect("in range");
        }
        let data = [
            Data::Chunk(octets(b"x").expect("o")),
            Data::End(Null),
            Data::Failed("no".into()),
        ];
        for (tag, d) in [0x80u8, 0x81, 0x82].into_iter().zip(data) {
            let der = d.to_der().expect("der");
            assert_eq!(der[0], tag);
            assert_eq!(Data::from_der(&der).expect("decode"), d);
            d.check().expect("in range");
        }
        let answers = [
            Answer::Takes(true),
            Answer::Memory(7),
            Answer::Start(octets(b"p").expect("o")),
            Answer::Declined(Null),
            Answer::Failed("f".into()),
        ];
        let kinds = ["takes", "memory", "start", "declined", "failed"];
        for ((tag, a), kind) in [0x80u8, 0x81, 0x82, 0x83, 0x84]
            .into_iter()
            .zip(answers)
            .zip(kinds)
        {
            let der = a.to_der().expect("der");
            assert_eq!(der[0], tag);
            assert_eq!(Answer::from_der(&der).expect("decode"), a);
            assert_eq!(a.kind(), kind);
            a.check().expect("in range");
        }
        let h = hello();
        assert_eq!(
            PluginHello::from_der(&h.to_der().expect("d")).expect("h"),
            h
        );
        let hh = HostHello::default();
        assert_eq!(
            HostHello::from_der(&hh.to_der().expect("d")).expect("h"),
            hh
        );
    }

    #[test]
    fn hellos_out_of_range_are_refused() {
        let host = HostHello::new();
        hello().check(&host).expect("good");
        assert_eq!(hello().offer(&Y).map(|o| o.id), Some(Y));
        assert!(
            hello()
                .offer(&ObjectIdentifier::new_unwrap("1.2.3"))
                .is_none()
        );
        let bad = |f: &dyn Fn(&mut PluginHello), want: &str| {
            let mut h = hello();
            f(&mut h);
            let e = h.check(&host).expect_err(want).to_string();
            assert!(e.contains(want), "{e}");
        };
        bad(&|h| h.version = 9, "interface version 9");
        bad(&|h| h.implementation = String::new(), "impl");
        bad(&|h| h.implementation = "a\u{7}".into(), "impl");
        bad(&|h| h.implementation = "é".into(), "impl");
        bad(&|h| h.implementation = "a".repeat(129), "impl");
        bad(&|h| h.offers.clear(), "offers nothing");
        bad(
            &|h| {
                h.offers = (0..257)
                    .map(|i| {
                        offer(
                            ObjectIdentifier::new_unwrap("1.2.3")
                                .push_arc(i)
                                .expect("arc"),
                        )
                    })
                    .collect()
            },
            "more than 256",
        );
        bad(
            &|h| h.offers.push(offer(X)),
            "offers 1.3.6.1.4.1.49974.1.0.1.2.99.1.1 twice",
        );
        bad(&|h| h.offers[0].writes = 0, "out of range");
        bad(&|h| h.offers[0].reads.clear(), "out of range");
        bad(&|h| h.offers[0].reads = vec![1; 65], "out of range");
        bad(&|h| h.offers[0].reads.push(0), "out of range");
        bad(&|h| h.offers[0].writes = 3, "doesn't read the format");
        bad(&|h| h.offers[0].max_expansion = Some(0), "expansion bound");
        assert!(good_impl(&"a".repeat(128)));
        for versions in [vec![], vec![1; 9], vec![0]] {
            assert!(HostHello { versions }.check().is_err());
        }
        host.check().expect("good");
    }

    #[test]
    fn requests_data_and_answers_out_of_range_are_refused() {
        let big = octets(&[0u8; MAX_PARAMS + 1]).expect("o");
        let bad = [
            Request::Takes(Takes {
                id: Y,
                name: "n".repeat(MAX_NAME + 1),
                head: octets(b"").expect("o"),
            }),
            Request::Takes(Takes {
                id: Y,
                name: String::new(),
                head: octets(&vec![0u8; MAX_HEAD + 1]).expect("o"),
            }),
            Request::Memory(Memory {
                id: X,
                format_version: 1,
                params: big.clone(),
            }),
            Request::Memory(Memory {
                id: X,
                format_version: 0,
                params: octets(b"").expect("o"),
            }),
            Request::Inverse(Inverse {
                id: X,
                format_version: 0,
                params: octets(b"").expect("o"),
                input_size: 0,
                output_size: 0,
            }),
        ];
        for r in bad {
            assert!(r.check().is_err(), "{r:?}");
        }
        for d in [
            Data::Chunk(octets(b"").expect("o")),
            Data::Chunk(octets(&vec![0u8; MAX_CHUNK + 1]).expect("o")),
            Data::Failed("f".repeat(MAX_FAILURE + 1)),
        ] {
            assert!(d.check().is_err());
        }
        for a in [
            Answer::Start(big),
            Answer::Failed("f".repeat(MAX_FAILURE + 1)),
        ] {
            assert!(a.check().is_err());
        }
    }

    #[test]
    fn truncate_keeps_whole_characters() {
        assert_eq!(truncate("héllo", 2), "h");
        assert_eq!(truncate("héllo", 3), "hé");
        assert_eq!(truncate("ab", 9), "ab");
        assert_eq!(octets(b"ab").expect("o").as_bytes(), b"ab");
    }
}
