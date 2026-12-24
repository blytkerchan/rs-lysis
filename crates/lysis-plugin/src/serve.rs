//! The plugin's side: answer a host's requests with a [`Transform`].

use std::io::{Read, Write};

use der::asn1::{Null, ObjectIdentifier};

use crate::error::{Error, ErrorKind, Result};
use crate::frame;
use crate::proto::{
    Answer, Data, Forwarded, HostHello, INTERFACE_VERSION, MAX_CHUNK, MAX_FAILURE, MAX_PARAMS,
    Offer, PluginHello, Request, octets, truncate,
};

/// What a plugin does. `serve` has already checked that each request names
/// a transform the plugin offers (and, for an inverse, a format version it
/// reads) and read exactly the input the host announced; it checks the
/// output before sending it.
pub trait Transform {
    /// The plugin's `impl` and what it offers.
    fn hello(&self) -> (String, Vec<Offer>);

    /// Whether prep step `id` takes the stream named `name` that starts
    /// with `head`.
    fn takes(&mut self, id: &ObjectIdentifier, name: &str, head: &[u8]) -> bool {
        let _ = (id, name, head);
        false
    }

    /// How much memory undoing data written as `format_version` with
    /// `params` needs, in octets.
    ///
    /// # Errors
    /// Why it can't say; sent to the host as `failed`.
    fn memory(
        &mut self,
        id: &ObjectIdentifier,
        format_version: u64,
        params: &[u8],
    ) -> std::result::Result<u64, String>;

    /// Prep or compress `input`, giving at most `output_limit` octets.
    ///
    /// # Errors
    /// Why it can't; sent to the host as `failed`.
    fn forward(
        &mut self,
        id: &ObjectIdentifier,
        input: Vec<u8>,
        output_limit: u64,
    ) -> std::result::Result<Forwarded, String>;

    /// Undo `input`, giving exactly `output_size` octets.
    ///
    /// # Errors
    /// Why it can't; sent to the host as `failed`.
    fn inverse(
        &mut self,
        id: &ObjectIdentifier,
        format_version: u64,
        params: &[u8],
        input: Vec<u8>,
        output_size: u64,
    ) -> std::result::Result<Vec<u8>, String>;
}

fn failed(out: &mut dyn Write, msg: &str) -> Result<()> {
    frame::write(out, &Answer::Failed(truncate(msg, MAX_FAILURE)))
}

/// Read exactly `size` octets of input as chunks and an end. `None` when the
/// host gave up on the request.
fn read_input(input: &mut dyn Read, size: u64) -> Result<Option<Vec<u8>>> {
    let mut data = Vec::new();
    loop {
        let d: Data = frame::read(input, "the host's data")?;
        d.check()?;
        match d {
            Data::Chunk(c) => {
                if data.len() as u64 + c.as_bytes().len() as u64 > size {
                    return Err(Error::protocol(
                        "the host sent more input than it announced",
                    ));
                }
                data.extend_from_slice(c.as_bytes());
            }
            Data::End(_) if data.len() as u64 == size => return Ok(Some(data)),
            Data::End(_) => {
                return Err(Error::protocol(
                    "the host sent less input than it announced",
                ));
            }
            Data::Failed(_) => return Ok(None),
        }
    }
}

/// Send a `start` answer, then `data` as chunks and an end.
///
/// # Errors
/// When writing fails.
pub fn send_output(out: &mut dyn Write, params: &[u8], data: &[u8]) -> Result<()> {
    frame::write(out, &Answer::Start(octets(params)?))?;
    send_data(out, data)
}

/// Send `data` as chunks and an end.
///
/// # Errors
/// When writing fails.
pub fn send_data(out: &mut dyn Write, data: &[u8]) -> Result<()> {
    for c in data.chunks(MAX_CHUNK) {
        frame::write(out, &Data::Chunk(octets(c)?))?;
    }
    frame::write(out, &Data::End(Null))
}

fn check_offer<'a>(
    hello: &'a PluginHello,
    id: &ObjectIdentifier,
) -> std::result::Result<&'a Offer, String> {
    hello
        .offer(id)
        .ok_or_else(|| format!("this plugin doesn't offer {id}"))
}

/// Answer the host's hello, then its requests until `bye` or the end of
/// input.
///
/// # Errors
/// When the host breaks the protocol, the transform's own hello is out of
/// range, or reading or writing fails.
pub fn serve(input: &mut dyn Read, out: &mut dyn Write, t: &mut dyn Transform) -> Result<()> {
    let host: HostHello = frame::read(input, "the host's hello")?;
    host.check()?;
    let (implementation, offers) = t.hello();
    let hello = PluginHello {
        version: INTERFACE_VERSION,
        implementation,
        offers,
    };
    hello.check(&host)?;
    frame::write(out, &hello)?;
    loop {
        let req: Request = match frame::read(input, "the host's request") {
            Err(e) if matches!(e.kind(), ErrorKind::Exited(_)) => return Ok(()),
            r => r?,
        };
        req.check()?;
        match req {
            Request::Bye(_) => return Ok(()),
            Request::Takes(r) => match check_offer(&hello, &r.id) {
                Ok(_) => {
                    let yes = t.takes(&r.id, &r.name, r.head.as_bytes());
                    frame::write(out, &Answer::Takes(yes))?;
                }
                Err(m) => failed(out, &m)?,
            },
            Request::Memory(r) => {
                let answer = check_offer(&hello, &r.id).and_then(|o| {
                    if o.reads(r.format_version) {
                        t.memory(&r.id, r.format_version, r.params.as_bytes())
                    } else {
                        Err(format!(
                            "this plugin doesn't read format {}",
                            r.format_version
                        ))
                    }
                });
                match answer {
                    Ok(n) => frame::write(out, &Answer::Memory(n))?,
                    Err(m) => failed(out, &m)?,
                }
            }
            Request::Forward(r) => {
                let Some(data) = read_input(input, r.input_size)? else {
                    continue;
                };
                let answer =
                    check_offer(&hello, &r.id).and_then(|_| t.forward(&r.id, data, r.output_limit));
                match answer {
                    Ok(Forwarded::Declined) => frame::write(out, &Answer::Declined(Null))?,
                    Ok(Forwarded::Output { params, data }) => {
                        if params.len() > MAX_PARAMS {
                            failed(out, "the transform's params are too long")?;
                        } else if data.len() as u64 > r.output_limit {
                            failed(out, "the transform's output is past the host's limit")?;
                        } else {
                            send_output(out, &params, &data)?;
                        }
                    }
                    Err(m) => failed(out, &m)?,
                }
            }
            Request::Inverse(r) => {
                let Some(data) = read_input(input, r.input_size)? else {
                    continue;
                };
                let answer = check_offer(&hello, &r.id).and_then(|o| {
                    if o.reads(r.format_version) {
                        t.inverse(
                            &r.id,
                            r.format_version,
                            r.params.as_bytes(),
                            data,
                            r.output_size,
                        )
                    } else {
                        Err(format!(
                            "this plugin doesn't read format {}",
                            r.format_version
                        ))
                    }
                });
                match answer {
                    Ok(out_data) if out_data.len() as u64 == r.output_size => {
                        send_output(out, &[], &out_data)?;
                    }
                    Ok(out_data) => failed(
                        out,
                        &format!(
                            "the transform gave {} octets, not {}",
                            out_data.len(),
                            r.output_size
                        ),
                    )?,
                    Err(m) => failed(out, &m)?,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{Forward, Inverse, Memory, Takes};
    use der::Decode;

    const X: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.49974.1.0.1.2.99.1.1");
    const Y: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.49974.1.0.1.2.99.1.7");

    /// Reverses its input; `fail` fails, `decline` declines, `big` gives
    /// too much, `params` gives too many params, `short` gives too little.
    struct Rev;

    impl Transform for Rev {
        fn hello(&self) -> (String, Vec<Offer>) {
            (
                "rev 1".into(),
                vec![Offer {
                    id: X,
                    writes: 1,
                    reads: vec![1],
                    max_expansion: None,
                }],
            )
        }
        fn memory(
            &mut self,
            _: &ObjectIdentifier,
            _: u64,
            p: &[u8],
        ) -> std::result::Result<u64, String> {
            if p == b"fail" {
                Err("no".into())
            } else {
                Ok(64)
            }
        }
        fn forward(
            &mut self,
            _: &ObjectIdentifier,
            mut input: Vec<u8>,
            limit: u64,
        ) -> std::result::Result<Forwarded, String> {
            match &input[..] {
                b"fail" => Err("asked".into()),
                b"decline" => Ok(Forwarded::Declined),
                b"big" => Ok(Forwarded::Output {
                    params: vec![],
                    data: vec![0; usize::try_from(limit).unwrap_or(0) + 1],
                }),
                b"params" => Ok(Forwarded::Output {
                    params: vec![0; MAX_PARAMS + 1],
                    data: vec![],
                }),
                _ => {
                    input.reverse();
                    Ok(Forwarded::Output {
                        params: b"r".to_vec(),
                        data: input,
                    })
                }
            }
        }
        fn inverse(
            &mut self,
            _: &ObjectIdentifier,
            _: u64,
            _: &[u8],
            mut input: Vec<u8>,
            _: u64,
        ) -> std::result::Result<Vec<u8>, String> {
            if input == b"short" {
                return Ok(vec![]);
            }
            input.reverse();
            Ok(input)
        }
    }

    fn enc(out: &mut Vec<u8>, m: &impl der::Encode) {
        frame::write(out, m).expect("write");
    }

    fn data(out: &mut Vec<u8>, bytes: &[u8]) {
        if !bytes.is_empty() {
            enc(out, &Data::Chunk(octets(bytes).expect("o")));
        }
        enc(out, &Data::End(Null));
    }

    fn forward(out: &mut Vec<u8>, id: ObjectIdentifier, input: &[u8], limit: u64) {
        enc(
            out,
            &Request::Forward(Forward {
                id,
                input_size: input.len() as u64,
                output_limit: limit,
            }),
        );
        data(out, input);
    }

    fn inverse(out: &mut Vec<u8>, id: ObjectIdentifier, fv: u64, input: &[u8], size: u64) {
        enc(
            out,
            &Request::Inverse(Inverse {
                id,
                format_version: fv,
                params: octets(b"").expect("o"),
                input_size: input.len() as u64,
                output_size: size,
            }),
        );
        data(out, input);
    }

    /// Run `serve` on `requests` after a host hello; the answers, split.
    fn run(requests: impl FnOnce(&mut Vec<u8>)) -> (Result<()>, Vec<Vec<u8>>) {
        let mut input = Vec::new();
        enc(&mut input, &HostHello::new());
        requests(&mut input);
        let mut out = Vec::new();
        let r = serve(&mut &input[..], &mut out, &mut Rev);
        let mut msgs = Vec::new();
        let mut rest = &out[..];
        while !rest.is_empty() {
            let m = frame::read_message(&mut rest).expect("msg");
            msgs.push(m);
        }
        (r, msgs)
    }

    fn answer(m: &[u8]) -> Answer {
        Answer::from_der(m).expect("answer")
    }

    fn failure(m: &[u8]) -> String {
        match answer(m) {
            Answer::Failed(f) => f,
            a => panic!("not failed: {a:?}"),
        }
    }

    #[test]
    fn a_plugin_answers_each_kind_of_request() {
        let (r, msgs) = run(|i| {
            enc(
                i,
                &Request::Takes(Takes {
                    id: X,
                    name: "f".into(),
                    head: octets(b"h").expect("o"),
                }),
            );
            enc(
                i,
                &Request::Memory(Memory {
                    id: X,
                    format_version: 1,
                    params: octets(b"").expect("o"),
                }),
            );
            forward(i, X, b"abc", 3);
            forward(i, X, b"decline", 9);
            inverse(i, X, 1, b"cba", 3);
            enc(i, &Request::Bye(Null));
        });
        r.expect("serve");
        let hello = PluginHello::from_der(&msgs[0]).expect("hello");
        assert_eq!(hello.implementation, "rev 1");
        assert_eq!(answer(&msgs[1]), Answer::Takes(false));
        assert_eq!(answer(&msgs[2]), Answer::Memory(64));
        assert_eq!(answer(&msgs[3]), Answer::Start(octets(b"r").expect("o")));
        assert_eq!(
            Data::from_der(&msgs[4]).expect("d"),
            Data::Chunk(octets(b"cba").expect("o"))
        );
        assert_eq!(Data::from_der(&msgs[5]).expect("d"), Data::End(Null));
        assert_eq!(answer(&msgs[6]), Answer::Declined(Null));
        assert_eq!(answer(&msgs[7]), Answer::Start(octets(b"").expect("o")));
        assert_eq!(
            Data::from_der(&msgs[8]).expect("d"),
            Data::Chunk(octets(b"abc").expect("o"))
        );
        assert_eq!(msgs.len(), 10);
    }

    #[test]
    fn a_plugin_refuses_what_it_doesnt_offer_and_checks_its_output() {
        let (r, msgs) = run(|i| {
            enc(
                i,
                &Request::Takes(Takes {
                    id: Y,
                    name: "f".into(),
                    head: octets(b"").expect("o"),
                }),
            );
            enc(
                i,
                &Request::Memory(Memory {
                    id: Y,
                    format_version: 1,
                    params: octets(b"").expect("o"),
                }),
            );
            enc(
                i,
                &Request::Memory(Memory {
                    id: X,
                    format_version: 2,
                    params: octets(b"").expect("o"),
                }),
            );
            enc(
                i,
                &Request::Memory(Memory {
                    id: X,
                    format_version: 1,
                    params: octets(b"fail").expect("o"),
                }),
            );
            forward(i, Y, b"abc", 9);
            forward(i, X, b"fail", 9);
            forward(i, X, b"big", 2);
            forward(i, X, b"params", 9);
            inverse(i, X, 2, b"abc", 3);
            inverse(i, X, 1, b"short", 5);
            inverse(i, Y, 1, b"abc", 3);
            // The host gives up on a request: no answer.
            enc(
                i,
                &Request::Forward(Forward {
                    id: X,
                    input_size: 4,
                    output_limit: 9,
                }),
            );
            enc(i, &Data::Failed("host gave up".into()));
            enc(
                i,
                &Request::Inverse(Inverse {
                    id: X,
                    format_version: 1,
                    params: octets(b"").expect("o"),
                    input_size: 4,
                    output_size: 4,
                }),
            );
            enc(i, &Data::Failed("host gave up".into()));
        });
        r.expect("ends at the end of input");
        let f: Vec<String> = msgs[1..].iter().map(|m| failure(m)).collect();
        let want = [
            "doesn't offer",
            "doesn't offer",
            "doesn't read format 2",
            "no",
            "doesn't offer",
            "asked",
            "past the host's limit",
            "params are too long",
            "doesn't read format 2",
            "gave 0 octets, not 5",
            "doesn't offer",
        ];
        assert_eq!(f.len(), want.len());
        for (got, want) in f.iter().zip(want) {
            assert!(got.contains(want), "{got} / {want}");
        }
    }

    #[test]
    fn a_host_that_breaks_the_protocol_is_refused() {
        let err = |f: &dyn Fn(&mut Vec<u8>)| run(|i| f(i)).0.expect_err("bad").to_string();
        assert!(
            err(&|i| {
                enc(
                    i,
                    &Request::Forward(Forward {
                        id: X,
                        input_size: 1,
                        output_limit: 9,
                    }),
                );
                data(i, b"ab");
            })
            .contains("more input")
        );
        assert!(
            err(&|i| {
                enc(
                    i,
                    &Request::Forward(Forward {
                        id: X,
                        input_size: 3,
                        output_limit: 9,
                    }),
                );
                data(i, b"ab");
            })
            .contains("less input")
        );
        assert!(
            err(&|i| {
                enc(
                    i,
                    &Request::Forward(Forward {
                        id: X,
                        input_size: 1,
                        output_limit: 9,
                    }),
                );
                enc(i, &Data::Chunk(octets(b"").expect("o")));
            })
            .contains("a chunk of 0")
        );
        assert!(err(&|i| enc(i, &Data::End(Null))).contains("request is not DER"));
        assert!(
            err(&|i| enc(
                i,
                &Request::Memory(Memory {
                    id: X,
                    format_version: 0,
                    params: octets(b"").expect("o")
                })
            ))
            .contains("format version 0")
        );
        // A bad host hello.
        let mut input = Vec::new();
        enc(&mut input, &HostHello { versions: vec![2] });
        let e = serve(&mut &input[..], &mut Vec::new(), &mut Rev).expect_err("version");
        assert!(e.to_string().contains("interface version 1"), "{e}");
        let mut input = Vec::new();
        enc(&mut input, &HostHello { versions: vec![] });
        assert!(serve(&mut &input[..], &mut Vec::new(), &mut Rev).is_err());
    }

    #[test]
    fn output_past_one_chunk_is_split() {
        let mut out = Vec::new();
        send_data(&mut out, &vec![7u8; MAX_CHUNK + 1]).expect("send");
        let mut rest = &out[..];
        let a: Data = frame::read(&mut rest, "a").expect("a");
        let b: Data = frame::read(&mut rest, "b").expect("b");
        let c: Data = frame::read(&mut rest, "c").expect("c");
        assert!(matches!(a, Data::Chunk(x) if x.as_bytes().len() == MAX_CHUNK));
        assert!(matches!(b, Data::Chunk(x) if x.as_bytes().len() == 1));
        assert_eq!(c, Data::End(Null));
        assert!(rest.is_empty());
    }

    #[test]
    fn the_default_takes_says_no() {
        struct Plain;
        impl Transform for Plain {
            fn hello(&self) -> (String, Vec<Offer>) {
                (String::new(), vec![])
            }
            fn memory(
                &mut self,
                _: &ObjectIdentifier,
                _: u64,
                _: &[u8],
            ) -> std::result::Result<u64, String> {
                Ok(0)
            }
            fn forward(
                &mut self,
                _: &ObjectIdentifier,
                _: Vec<u8>,
                _: u64,
            ) -> std::result::Result<Forwarded, String> {
                Ok(Forwarded::Declined)
            }
            fn inverse(
                &mut self,
                _: &ObjectIdentifier,
                _: u64,
                _: &[u8],
                _: Vec<u8>,
                _: u64,
            ) -> std::result::Result<Vec<u8>, String> {
                Ok(vec![])
            }
        }
        let mut p = Plain;
        assert!(!p.takes(&X, "a", b"b"));
        assert_eq!(p.memory(&X, 1, b"").expect("m"), 0);
        assert_eq!(p.forward(&X, vec![], 0).expect("f"), Forwarded::Declined);
        assert!(p.inverse(&X, 1, b"", vec![], 0).expect("i").is_empty());
        // Its own hello is out of range, so serve refuses to send it.
        let mut input = Vec::new();
        enc(&mut input, &HostHello::new());
        let e = serve(&mut &input[..], &mut Vec::new(), &mut p).expect_err("hello");
        assert!(e.to_string().contains("impl"), "{e}");
    }
}
