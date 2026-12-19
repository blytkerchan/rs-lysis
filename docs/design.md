# Lysis: design (draft 1)

Lysis is a small Rust tool that compresses one file at a time for the family archive. It undoes compression that is already inside a file, tries several compressors, keeps the smallest result, checks that the result restores to the exact original, and writes it in a DER container.

Status: design checked against current crate documentation on 2026-12-19. Scaffolding is up for review in <https://github.com/blytkerchan/rs-lysis> (no compression code yet). Licence: Apache-2.0.

## Bottom line

- The design holds up. Every piece named on the call exists as a Rust crate, and every licence is compatible with Apache-2.0, except cmix (GPL-3.0), which stays shelved and can only ever be called as a separate program.
- **OpenZL is the weak point for a 10-year archive.** It is pre-1.0 (v0.2.0 is the latest release), its own README says the API and compressed format are still subject to change, and the only promise is that release-tagged payloads stay decodable "for at least the next several years". The Rust bindings are third-party. Lysis should treat it as experimental: it only wins when it beats the best stable codec by a clear margin, and the exact decoder used is kept next to the archive.
- **Expect small overall gains on this archive.** Most of the bytes are video, which no lossless compressor shrinks by more than a percent or two. Lysis pays off on the research data, text, PDFs and Office files. Deduplication will save more space than Lysis.
- One open question for the prototype: whether preflate-rs's container crate can hand back its uncompressed output (so Lysis can try other compressors on it), or only its own zstd-wrapped output. If only the latter, Lysis uses the lower-level preflate-rs API with its own stream scanner.

## Library first, thin CLI

All behaviour lives in the `lysis` library crate, with a public API that other software can embed (for example a backup app, or the S3 push tool). The `lysis` command is a separate `lysis-cli` crate that only parses arguments, calls the library and prints results. No pipeline, codec or format logic goes in the CLI.

Planned library API (shape, not final names):

- `lysis::compress(input: impl Read, opts: &Options) -> Result<Report>` writing to a `Write` sink, plus a path-based convenience function.
- `lysis::restore(input: impl Read, output: impl Write) -> Result<Report>`.
- `lysis::verify(input) -> Result<Report>` (round-trip check on an existing `.lys` file).
- `lysis::inspect(input) -> Result<Header>` (read the DER header only).
- `Options` holds the candidate list, the experimental margin, window caps and parallelism; `Report` holds sizes, the winning codec, prep steps and timings.
- Codecs and prep steps sit behind traits (`Codec`, `Prep`), each behind a Cargo feature, so an embedder can drop OpenZL or add a codec without forking.

## Pipeline

For each input file:

1. **Read and hash.** Stream the file once, computing SHA-256 and size. Record name and modification time.
2. **Classify.** Look at magic bytes and extension: video/audio, JPEG, PNG, ZIP family (docx/xlsx/pptx/odt/zip/epub), PDF, gzip, text-like, other binary.
3. **Short-circuit incompressible files.** For video, audio and other already-compressed media, run only a quick zstd level 3 on the first few MB. If it saves under 1%, store the file (codec `stored`) and skip the expensive candidates. This keeps video from costing hours of CPU for nothing.
4. **Prep (undo existing compression).**
   - ZIP family, PNG, gzip: preflate-rs. Deflate streams are inflated into plaintext plus a small corrections record, so the original bytes can be rebuilt bit for bit. Corrections are typically well under 1% of the inflated size.
   - PDF: find `/FlateDecode` streams and run them through preflate-rs the same way (the preflate-rs container crate lists ZIP, PNG and JPEG, so the PDF scanner may be ours to write).
   - Default is reversible (byte-exact). An `--inflate-only` mode, which leaves PDFs inflated as discussed on the call, is allowed but marked non-reversible in the header: the restored file is a valid PDF with different bytes, so it breaks signed PDFs and any hash recorded elsewhere. I suggest keeping the default reversible.
   - If preflate can't reproduce a stream exactly, that stream is left as is. Prep never loses data.
5. **Candidates, in parallel.** Each candidate writes to its own temp file, so memory stays bounded for large files:
   - `zstd` level 19, and `--ultra` 22 with long-distance matching and a large window for big files (window capped to keep restore memory sane, e.g. 2^27 to 2^30).
   - `xz` (LZMA2) preset 9 extreme. Often a few percent better than zstd on text, slower.
   - `openzl`, only for inputs with a matching format profile (CSV, Parquet, numeric arrays). On anything else OpenZL falls back to zstd internally, so running it there is wasted time.
   - `stored`, always, as the floor.
6. **Pick the winner.** Smallest output wins, with one rule: an experimental codec (OpenZL now, cmix later) only wins if it is at least 5% smaller than the best stable codec. Otherwise the stable codec wins.
7. **Write** the DER file (layout below), streaming the winning temp file into the payload.
8. **Round-trip check** (below). Only after it passes is the output kept and the temp files deleted.

Lysis works per file. Packing many `.lys` files into one object per year for Deep Archive is a separate step (tar is fine, since the members are already compressed), and so is deduplication, which runs before Lysis on content hashes.

## Round-trip check

- Restore from the written `.lys` file, not from in-memory state, using the same code path as a real restore: parse DER, check the payload digest, decompress, undo prep.
- Stream the restored bytes through SHA-256 and compare with the header's original digest. Byte count must match too.
- In `--inflate-only` mode, compare against the `restoredDigest` instead, and also check that inflating the original and the restored file gives identical content.
- On any mismatch: fall back to the next-best candidate and check again; if all fail, write the file as `stored`. Log every fallback, because a mismatch means a codec or prep bug.
- Later, a `lysis verify` command re-runs this check on archived files, for example on a yearly sample after restore from Deep Archive.

## File format (DER)

The whole file is one DER value. There are no raw magic bytes; the first field is an object identifier, which plays the role of the magic number. That keeps the file readable with standard tools such as `openssl asn1parse` and `dumpasn1`.

The identifier uses the `2.25` arc (an OID made from a UUID), so no registration is needed. If Vlinder gets an IANA Private Enterprise Number later, version 2 can move under it.

```asn1
Lysis-Format-1 DEFINITIONS EXPLICIT TAGS ::= BEGIN

-- 2.25 arc from UUID 7516979c-f3f2-4fe3-8996-99f1a7249cb5
id-lysis-v1 OBJECT IDENTIFIER ::=
    { joint-iso-itu-t uuid(25) 155636981116664221664254701887157476533 }

LysisFile ::= SEQUENCE {
    header   Header,
    payload  OCTET STRING        -- winning codec's output; written last
}

Header ::= SEQUENCE {
    formatId       OBJECT IDENTIFIER,   -- id-lysis-v1
    version        INTEGER (1),
    original       OriginalInfo,
    prep           SEQUENCE OF PrepStep, -- in the order applied; empty if none
    codec          CodecInfo,
    payloadDigest  Digest,              -- of the payload bytes; detects storage corruption before decoding
    created        GeneralizedTime,
    tool           UTF8String           -- e.g. "lysis 0.1.0 (preflate-rs 0.7.6, zstd 1.5.7)"
}

OriginalInfo ::= SEQUENCE {
    name            UTF8String OPTIONAL,
    size            INTEGER (0..MAX),
    digest          Digest,
    modified        GeneralizedTime OPTIONAL,
    restoredDigest  [0] Digest OPTIONAL -- present only when a prep step is not byte-exact
}

Digest ::= SEQUENCE {
    algorithm  OBJECT IDENTIFIER,       -- id-sha256 2.16.840.1.101.3.4.2.1
    value      OCTET STRING
}

PrepStep ::= SEQUENCE {
    kind        PrepKind,
    impl        UTF8String,             -- crate and exact version, e.g. "preflate-rs 0.7.6"
    reversible  BOOLEAN,
    params      OCTET STRING OPTIONAL
}

PrepKind ::= ENUMERATED {
    preflateContainer (1),   -- ZIP, PNG, gzip via preflate-rs
    preflatePdf       (2),   -- PDF FlateDecode streams via preflate-rs
    inflateOnly       (3),   -- not byte-exact
    ...
}

CodecInfo ::= SEQUENCE {
    codec   Codec,
    impl    UTF8String,                 -- library and exact version
    params  OCTET STRING OPTIONAL       -- e.g. level, window log
}

Codec ::= ENUMERATED {
    stored (0),
    zstd   (1),
    xz     (2),
    openzl (3),
    cmix   (4),                         -- reserved; shelved
    ...
}

END
```

Notes on the format:

- **Why the payload goes last.** The header is small and decoded first; the payload can be many GB and is streamed. Lysis writes the payload's tag and length by hand (the length is known because the candidate already sits in a temp file) and copies the bytes. The result is still plain definite-length DER, so no BER indefinite-length encoding is needed.
- **Reading.** Read the outer tag and length, then the header's tag and length, decode the header with the `der` crate from a bounded buffer, then stream the payload. The `der` crate is strict DER with no BER mode, which suits writing but means the outer layer is parsed by a few dozen lines of our own code. No need for rasn.
- **Unknown values.** A newer codec or prep kind in an older Lysis gives a clear error ("needs a newer lysis"), never a wrong restore.
- **Exact versions** of preflate-rs and each codec go in the header, because preflate-rs makes no promise that its corrections format stays stable across versions.

## Crates and libraries (checked 2026-12-19)

| Piece | Crate | Status | Licence | Apache-2.0 OK? |
| --- | --- | --- | --- | --- |
| Deflate re-creation | `preflate-rs` 0.7.6 (github.com/microsoft/preflate-rs) | Exists, pure Rust, `forbid(unsafe_code)`, Rust 1.89+. Container crate scans ZIP, PNG, JPEG. Says it runs in production cloud storage. No format-stability promise. | Apache-2.0 | Yes |
| zstd | `zstd` 0.14.5 (with `zstd-safe`, `zstd-sys`) | Mature. Bundled C source builds statically by default; `zstdmt` feature for threads; long-distance matching and window log exposed through `zstd-safe` parameters. | Bindings BSD-3-Clause; C library BSD or GPLv2 (use under BSD) | Yes |
| xz / LZMA2 | `liblzma` 0.4.x (maintained successor to `xz2`) | Exists, can build xz statically. | MIT or Apache-2.0; xz itself 0BSD | Yes |
| OpenZL | upstream facebook/openzl v0.2.0; Rust: `openzl-sys` (third-party raw FFI, binds 0.3.0), `rust-openzl` 0.1.0 | Pre-1.0. C11/C++17 library with a C header. Upstream says API, format and codec set may change; only release-tagged versions are for real use. Bindings tested on x86_64 glibc only. | Upstream BSD; `openzl-sys` MIT or Apache-2.0 | Yes |
| DER | `der` 0.8.x with `derive` (RustCrypto) | Mature, widely used. Strict DER only, no BER. | MIT or Apache-2.0 | Yes |
| Hash | `sha2` (RustCrypto) | Mature. | MIT or Apache-2.0 | Yes |
| Parallelism | `std::thread` or `rayon` | Mature. | MIT or Apache-2.0 | Yes |
| cmix (shelved) | none in Rust; C++ program | Very slow, research-grade. | GPL-3.0 | **No if linked.** Only as a separate executable that Lysis runs, if ever. |

The name `lysis` is free on crates.io today.

## Building for long-term restore

- Static musl binaries for x86_64 and aarch64, built in CI from a tagged commit with `Cargo.lock` committed and dependencies vendored (`cargo vendor`).
- Each binary release, its source tarball (with vendored crates, including the OpenZL and zstd C sources) and this format spec are stored in the archive bucket next to the data, so a restore in 10 years doesn't depend on crates.io or GitHub.
- zstd, liblzma and preflate-rs build for musl without trouble. OpenZL's C++17 part on musl is unproven: the prototype needs to try it (zig or a musl C++ toolchain). If it fails, OpenZL is off until it works.

## Risks

1. **OpenZL format churn.** Pre-1.0, third-party bindings, "several years" promise. Mitigation: experimental-margin rule, pinned decoder stored with the archive, and a one-off re-pack to zstd or xz later if needed.
2. **preflate-rs corrections format** may change between versions. Mitigation: exact version in the header and the matching binary kept.
3. **Little gain on video.** Mitigation: short-circuit to `stored` so it costs little time.
4. **Memory and time.** zstd ultra with a big window and xz 9e are slow and memory-hungry on multi-GB files. Mitigation: window cap, size-based candidate list, bounded parallelism.
5. **Research data rules.** Not a technical risk, but some of Christelle's research files may be covered by an ethics approval or data management plan that limits where they're stored.

## Rough gains by file type

These are typical figures from general experience with these formats, not measured on your files. A real number needs the prototype and a sample run.

| File type | Expected size reduction | Main driver |
| --- | --- | --- |
| Video and audio (MP4, MOV, MKV, MP3, AAC) | 0 to 2% | Already compressed; stored |
| JPEG photos | 0 to 3% (about 20% would need a JPEG recompressor such as Lepton, a possible later codec) | Already compressed |
| PNG | 10 to 30% | preflate + xz or zstd |
| Office files (docx, xlsx, pptx) | 20 to 50% versus the original file; less when embedded photos dominate | preflate on the ZIP, then xz |
| PDF, text-heavy | 15 to 40% | preflate on FlateDecode streams |
| PDF, scanned or image-heavy | 0 to 5% | Images already compressed |
| Plain text, CSV, logs, code, LaTeX | 70 to 90% (3 to 10 times smaller) | xz or zstd |
| Numeric research data (binary arrays, CSV of numbers) | 25 to 60%; OpenZL's own published example went from 7.2 MB to 3.5 MB where zstd -3 reached 5.5 MB | OpenZL where it has a profile |

Since most of the family archive is video, the total saving will probably be in the single digits as a percentage of all bytes, with large savings concentrated in the research data and documents.

## Project setup and engineering practice

This follows the vln-devsecops `guidance` repository (compliance scaffold, release-please runbook, SCA runbook, bootstrap standard).

- **Layout.** Cargo workspace: `crates/lysis` (library) and `crates/lysis-cli` (binary named `lysis`). Shared version, edition, licence and lints in the workspace `Cargo.toml`; `unsafe_code` is forbidden workspace-wide. Any OpenZL FFI will need its own small crate with that lint relaxed.
- **Tests first, both kinds.** Every behaviour gets a Gherkin scenario (cucumber-rs, `tests/features/*.feature` in each crate) and unit tests written before the code. Library features cover the round trip, codec selection, the experimental margin, prep reversibility and DER parsing (including corrupt and truncated files); CLI features cover argument handling and exit codes. Property tests (proptest) for the DER schema and round trip are a likely addition with the prototype.
- **CI** (`ci_rust`): fmt and clippy (`-D warnings`), then on Linux (`x86_64-unknown-linux-musl`, static) and Windows (`x86_64-pc-windows-msvc`, static CRT): unit tests, BDD tests and a release build, with the binaries uploaded as artifacts. The guidance repo's YAML and Markdown lint workflows are copied in as-is.
- **Dependency scanning.** SBOM and Grype vulnerability scanning through `vln-devsecops/actions-sca-syft-grype@v1` (baseline on push to `dev`, PR scans, weekly mainline scan), as the SCA runbook describes. SonarQube is left out by choice, though the guidance notes that SonarQube Community Build does analyse Rust.
- **Dependabot.** `cargo` and `github-actions` ecosystems, weekly, with coupled crates grouped (zstd family, RustCrypto DER crates, hashes, preflate, OpenZL, cucumber, tokio) so one is never bumped alone. The guidance repo's Dependabot auto-merge gate is included verbatim; it stays inert until the org's auto-merge GitHub App is installed on this repo.
- **Releases.** release-please, tag-only variant from the runbook (floating `vX` and `vX.Y` tags), triggered on `dev`, one repo-wide version (`simple` release type, bumping `workspace.package.version`). Commits follow Conventional Commits; format changes are breaking unless they only add a codec or prep kind.
- **Bootstrap.** `bootstrap` (Bash, sourced), `Bootstrap.ps1` (PowerShell 7) and a `dot-env` template, per the bootstrap standard.

## Prototype plan (waits for Ronald's yes)

1. Scaffolding (done, in review): workspace, licence, CI, Dependabot, release-please, SCA, bootstrap.
2. DER schema with `der` derive, plus round-trip unit tests and an `asn1parse` check.
3. zstd, xz and stored candidates with the winner rule and round-trip check.
4. preflate-rs prep for ZIP, PNG and gzip; then the PDF stream scanner.
5. OpenZL behind a feature flag, and the musl C++ build test.
6. A `lysis stats` report on a sample folder, to replace the rough table above with measured numbers.

## Sources

- preflate-rs: <https://github.com/microsoft/preflate-rs> and <https://docs.rs/crate/preflate-rs/latest>
- OpenZL: <https://github.com/facebook/openzl>, <https://github.com/facebook/openzl/releases>, <https://lwn.net/Articles/1053018/>
- openzl-sys: <https://docs.rs/crate/openzl-sys/latest>
- zstd crate: <https://docs.rs/crate/zstd/latest>
- liblzma crate: <https://github.com/Portable-Network-Archive/liblzma-rs>
- der crate: <https://docs.rs/der/=0.8.3/>
