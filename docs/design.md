# Lysis: design (draft 2)

Lysis is an open experiment in lossless archiving, written in Rust. For each file it undoes compression that is already inside it, tries several compressors, keeps the smallest result and checks that the result restores to the exact original. It writes one archive file that can hold many files, in a DER-based format that stores identical content only once.

Status: design checked against current crate documentation on 2026-12-19. Scaffolding is up for review in <https://github.com/blytkerchan/rs-lysis> (no compression code yet). Licence: Apache-2.0.

## Bottom line

- The design holds up. Every piece exists as a Rust crate, and every licence is compatible with Apache-2.0, except cmix (GPL-3.0), which stays shelved and can only ever be called as a separate program.
- **OpenZL is the weak point for long-term archives.** It is pre-1.0 (v0.2.0 is the latest release), its own README says the API and compressed format are still subject to change, and the only promise is that release-tagged payloads stay decodable "for at least the next several years". The Rust bindings are third-party. Lysis treats it as experimental: it only wins when it beats the best stable codec by at least 10% (configurable), it can be excluded entirely, and the exact decoder used is kept next to the archive.
- **Already-compressed media gains almost nothing.** Video, audio and JPEG shrink by a few percent at most; the gains are in text, structured data, PDFs and Office files. Deduplication in the format, of whole files and of blocks within files, helps wherever the same content appears more than once.
- One open question for the prototype: whether preflate-rs's container crate can hand back its uncompressed output (so Lysis can try other compressors on it), or only its own zstd-wrapped output. If only the latter, Lysis uses the lower-level preflate-rs API with its own stream scanner.
- Format decisions (Ronald, 2026-12-19): the archive is a sequence of DER records, so it streams and can be appended to; and the format version is a field in the header, so the format's object identifier never changes.

## Library first, thin CLI

All behaviour lives in the `lysis` library crate, with a public API that other software can embed. The `lysis` command is a separate `lysis-cli` crate that only parses arguments, calls the library and prints results. No pipeline, codec or format logic goes in the CLI.

Planned library API (shape, not final names):

- `ArchiveWriter::create(sink: impl Write, opts: Options)`, then `add_file(path, reader, metadata)` for each file, then `finish() -> Report`.
- `ArchiveReader::open(source: impl Read + Seek)`, with `entries()`, `extract(entry, sink)`, `extract_all(dir)` and `verify() -> Report`.
- `Options`:
  - `exclude_codecs: BTreeSet<CodecId>`: codecs never tried. Empty by default.
  - `experimental_margin: Percent`: how much smaller an experimental codec must be to win. Default 10%. See "Picking the winner".
  - `chunking: Chunking { enabled, threshold, min, avg, max }`: block-level deduplication, on by default, see "Deduplication".
  - Window caps, parallelism and the incompressible-media threshold.
- `Report` holds sizes, the winning codec per file, dedup hits, prep steps and timings.
- Codecs and prep steps sit behind traits (`Codec`, `Prep`). Each codec declares whether it is stable or experimental. Each also sits behind a Cargo feature, so an embedder can build without OpenZL or add a codec without forking.

Planned CLI (thin, one flag per option):

- `lysis create -o out.lys <paths...>`, `lysis list <archive>`, `lysis extract <archive> [-C dir] [paths...]`, `lysis verify <archive>`, `lysis --version`.
- `--exclude-codec <name>`, repeatable, for example `--exclude-codec openzl`.
- `--experimental-margin <percent>`, default `10`.
- `--no-chunking`, `--chunk-threshold <size>`, `--chunk-min <size>`, `--chunk-avg <size>`, `--chunk-max <size>` (sizes take KiB/MiB suffixes).

## Pipeline

For each input file:

1. **Read and hash.** Stream the file once, computing SHA-256 and size. Record its relative path and modification time.
2. **Deduplicate whole files.** If an identical file (same SHA-256) is already in the archive, add only a file entry that points at the existing content and stop here.
3. **Classify.** Look at magic bytes and extension: video/audio, JPEG, PNG, ZIP family (docx/xlsx/pptx/odt/zip/epub), PDF, gzip, text-like, other binary.
4. **Short-circuit incompressible files.** For video, audio and other already-compressed media, run only a quick zstd level 3 on the first few MB. If it saves under 1%, store the file (codec `stored`) and skip the expensive candidates.
5. **Prep (undo existing compression).**
   - ZIP family, PNG, gzip: preflate-rs. Deflate streams are inflated into plaintext plus a small corrections record, so the original bytes can be rebuilt bit for bit. Corrections are typically well under 1% of the inflated size.
   - PDF: find `/FlateDecode` streams and run them through preflate-rs the same way (the preflate-rs container crate lists ZIP, PNG and JPEG, so the PDF scanner may be ours to write).
   - Default is reversible (byte-exact). An `inflate-only` mode, which leaves PDFs inflated, is allowed but marked non-reversible in the archive: the restored file is a valid PDF with different bytes, so it breaks signed PDFs and any hash recorded elsewhere. I suggest keeping the default reversible.
   - If preflate can't reproduce a stream exactly, that stream is left as is. Prep never loses data.
6. **Candidates, in parallel.** Each candidate writes to its own temp file, so memory stays bounded for large files. Excluded codecs are skipped.
   - `zstd` level 19, and `--ultra` 22 with long-distance matching and a large window for big files (window capped to keep restore memory sane, e.g. 2^27 to 2^30).
   - `xz` (LZMA2) preset 9 extreme. Often a few percent better than zstd on text, slower.
   - `openzl` (experimental), only for inputs with a matching format profile (CSV, Parquet, numeric arrays). On anything else OpenZL falls back to zstd internally, so running it there is wasted time.
   - `stored`, always, as the floor. It can't be excluded.
7. **Pick the winner** (below).
8. **Chunk and write.** If the file is at least the chunk threshold, cut its prepped stream into content-defined chunks; otherwise it is one chunk. Look up each chunk's SHA-256 in the index, compress only the chunks not already stored with the winning codec, write them as blobs, and record the content for the manifest.
9. **Round-trip check** (below).

### Picking the winner

- Let **S** be the smallest output among the stable candidates (zstd, xz, stored), and **E** the smallest output among the experimental candidates (OpenZL now, cmix if it ever comes back). Sizes are the compressed payload bytes for that content, summed over its blobs.
- The experimental candidate wins only if **E ≤ S × (1 − m)**, where **m** is the experimental margin. With the default m = 10%, OpenZL has to be at least 10% smaller than the best stable codec. Otherwise the stable candidate wins.
- m = 0 means plain smallest-wins. m = 100% means an experimental codec can never win, but it still costs the time to run it, so `--exclude-codec` is the better way to turn one off.
- The margin is a writer setting. It isn't stored in the archive, because a reader doesn't need it.

## Deduplication

Deduplication happens in the format itself, at two levels, both on by default:

- **Whole files.** Each distinct original is stored once, keyed by its SHA-256. Every path that has that content gets its own file entry pointing at the same content. This costs nothing in compression ratio and skips all the work for a repeated file.
- **Blocks within files.** The prepped stream of every file at or above the chunk threshold is cut into content-defined chunks with FastCDC (the `fastcdc` crate's `v2020` streaming chunker). Content-defined cut points depend on the bytes around them, so an insertion near the start of a file moves only the nearby boundaries and every later chunk still matches. Files that share long runs (versions of a document, a dataset with appended rows, a trimmed copy of a recording) store the shared chunks once. Each chunk is a blob keyed by the SHA-256 of its bytes.

Chunking runs after prep, so two Office files or PDFs that differ only in their deflate settings still share chunks of their inflated content.

**Chunking parameters** (library `Options::chunking`, CLI flags in brackets):

| Setting | Default | Meaning |
| --- | --- | --- |
| enabled (`--no-chunking`) | on | Off means whole-file dedup only. |
| threshold (`--chunk-threshold`) | 4 MiB | Files smaller than this are one chunk. |
| min (`--chunk-min`) | 256 KiB | No chunk is smaller, except the last. |
| avg (`--chunk-avg`) | 1 MiB | Target average chunk size. |
| max (`--chunk-max`) | 4 MiB | No chunk is larger. |

Smaller chunks find more duplicates but compress a little worse (each chunk is compressed on its own, without the context of its neighbours) and make the manifest larger. The defaults favour compression; the `lysis stats` run planned for the prototype is where to tune them.

**Codec choice with chunks.** The candidates compete once per content on its whole prepped stream, which is where their relative sizes are measured. The winning codec then compresses each new chunk on its own. A chunk that is already in the archive is reused as stored, whatever codec it was written with.

**Parameters across appends.** The manifest records the chunking parameters that were used. An append adopts them unless the caller overrides them, because different parameters produce different cut points, and the new chunks would stop matching the old ones. Mismatched parameters never break an archive; they only lose dedup.

`fastcdc`'s `v2020` chunker returns the same cut points for the same input and parameters, but the crate notes that its implementations differ from each other, so the algorithm is recorded in the manifest along with the sizes.

### The dedup index

The manifest is the dictionary. Every key is a SHA-256 digest (the algorithm named once in `ArchiveHeader.digestAlgorithm`):

- `Manifest.blobs` maps each blob key (SHA-256 of the blob's decoded bytes) to the byte offset of its record in the file. Each key appears once, so each chunk or whole-file stream is stored once.
- `Manifest.contents` maps each original file's SHA-256 to its `Content`: how to rebuild it (prep steps and the ordered list of blob keys).
- `Manifest.files` maps each path to the SHA-256 of its original. Many paths can share one `Content`.

While writing, the writer keeps the same two maps in memory as hash tables (blob key to offset, original digest to content). Before compressing anything it looks up the original's digest, and before writing a chunk it looks up the chunk's key; a hit means only a reference is added.

Appending to an existing archive:

1. Read the trailer from the end of the file, check its digest, and read the newest manifest.
2. Load its blob and content maps into the writer's hash tables.
3. Write new blob records after the old trailer, only for keys not already present.
4. Write a new manifest holding the old entries plus the new ones, with `previous` pointing at the old manifest's offset, then a new trailer.

A path that is added again replaces the old entry for that path in the new manifest; the old content and its blobs stay in the file (an append never rewrites earlier bytes) and are still reachable from the previous manifest. A later `lysis compact` could copy only the live blobs to a new archive.

## Round-trip check

- After `finish()`, the writer reopens the archive it just wrote, using the same code path as a real extract: parse the records, check each blob's payload digest, decompress, reassemble the chunks, undo prep.
- Each restored content is streamed through SHA-256 and compared with its original digest. Byte count must match too.
- In `inflate-only` mode, compare against the `restoredDigest` instead, and also check that inflating the original and the restored file gives identical content.
- On any mismatch: rewrite that content with the next-best candidate and check again; if all fail, store it as `stored`. Log every fallback, because a mismatch means a codec or prep bug.
- `lysis verify` runs the same check on any existing archive.

## File format (DER)

### Layout

**Decided: a sequence of DER records.** The file is a series of self-contained DER values, each one a `LysisRecord`: one `ArchiveHeader` first, then `Blob` records as they are written, then the `Manifest`, then a fixed-size `Trailer`.

- Writing streams: each blob's length is known when it is written (it sits in a temp file), but the total size of the archive isn't, so no outer wrapper is needed.
- Random access: the trailer at the end gives the offset of the manifest, and the manifest gives the offset of every blob.
- Appending: new blobs, a new manifest and a new trailer can be added after the old trailer. The newest manifest wins, and older ones stay readable. This lets a later run add files and deduplicate against what's already there without rewriting the archive.
- Recovery: if the end of the file is lost, a reader can still walk the records from the start and recover every complete blob.
- Each record parses with `openssl asn1parse` (with `-offset` for the later ones) and `dumpasn1`.

**Rejected alternative: one single DER value.** Wrapping everything in one outer `SEQUENCE` makes the whole file one DER value, but DER needs that outer length before the first byte. The writer would have to write everything to a temp file first and then copy it behind the header, which means twice the disk I/O and twice the temporary space, and appending would mean rewriting the whole archive. A BER indefinite-length outer wrapper avoids the copy, but then the file is BER, not DER.

### ASN.1 module

The format identifier sits under Vlinder Software's IANA Private Enterprise Number, 49974: `.1` for general, `.0` for file formats, `.1` for Lysis, so `id-lysis` is `1.3.6.1.4.1.49974.1.0.1`. This identifier is permanent: the format version is carried in `ArchiveHeader.version`, so a new format version never needs a new OID.

```asn1
Lysis-Format-1 DEFINITIONS EXPLICIT TAGS ::= BEGIN

-- Vlinder Software, IANA Private Enterprise Number 49974
id-vlinder OBJECT IDENTIFIER ::=
    { iso(1) identified-organization(3) dod(6) internet(1) private(4)
      enterprise(1) 49974 }
id-vlinder-general     OBJECT IDENTIFIER ::= { id-vlinder 1 }
id-vlinder-fileformat  OBJECT IDENTIFIER ::= { id-vlinder-general 0 }
id-lysis               OBJECT IDENTIFIER ::= { id-vlinder-fileformat 1 }

id-sha256 OBJECT IDENTIFIER ::=
    { joint-iso-itu-t(2) country(16) us(840) organization(1) gov(101)
      csor(3) nistAlgorithm(4) hashAlgs(2) 1 }

-- A Lysis file is a sequence of these records, each a complete DER value:
--   archiveHeader, blob*, manifest, trailer, [blob*, manifest, trailer]*
LysisRecord ::= CHOICE {
    archiveHeader  [0] ArchiveHeader,
    blob           [1] Blob,
    manifest       [2] Manifest,
    trailer        [3] Trailer
}

ArchiveHeader ::= SEQUENCE {
    formatId         OBJECT IDENTIFIER,   -- id-lysis; acts as the magic number
    version          INTEGER (1),
    digestAlgorithm  OBJECT IDENTIFIER,   -- id-sha256; used for every Digest below
    created          GeneralizedTime,
    tool             UTF8String           -- e.g. "lysis 0.1.0"
}

Digest ::= OCTET STRING (SIZE (32))      -- SHA-256 output

-- Compressed bytes. The key is the digest of the decoded (decompressed) bytes,
-- so identical chunks from different files share one blob.
Blob ::= SEQUENCE {
    key            Digest,
    codec          CodecInfo,
    decodedSize    INTEGER (0..MAX),
    payloadDigest  Digest,               -- of payload; detects storage corruption before decoding
    payload        OCTET STRING          -- codec output; always the last field
}

-- How to rebuild one distinct original file.
Content ::= SEQUENCE {
    originalDigest  Digest,              -- dedup key for whole files
    originalSize    INTEGER (0..MAX),
    prep            SEQUENCE OF PrepStep, -- in the order applied; empty if none
    parts           SEQUENCE OF Digest,  -- blob keys; their decoded bytes, concatenated,
                                         -- are the prepped stream (one part if not chunked)
    restoredDigest  [0] Digest OPTIONAL  -- present only when a prep step is not byte-exact
}

FileEntry ::= SEQUENCE {
    path      UTF8String,                -- relative, '/'-separated, normalised (NFC, no '..')
    content   Digest,                    -- originalDigest of a Content in this manifest
    modified  GeneralizedTime OPTIONAL,
    mode      INTEGER OPTIONAL           -- POSIX permission bits, if recorded
}

BlobLocation ::= SEQUENCE {
    key     Digest,
    offset  INTEGER (0..MAX)             -- byte offset of the blob record in this file
}

Manifest ::= SEQUENCE {
    previous   [0] INTEGER (0..MAX) OPTIONAL, -- offset of the manifest this one supersedes
    chunking   [1] ChunkingParams OPTIONAL,   -- absent if no content was chunked
    blobs      SEQUENCE OF BlobLocation, -- sorted by key, no duplicates
    contents   SEQUENCE OF Content,      -- sorted by originalDigest, no duplicates
    files      SEQUENCE OF FileEntry     -- sorted by path, no duplicates
}

-- Always the last record, and always the same size, so a reader can find it
-- by reading a fixed number of bytes from the end of the file.
Trailer ::= SEQUENCE {
    formatId        OBJECT IDENTIFIER,   -- id-lysis again, to confirm the trailer
    manifestOffset  OCTET STRING (SIZE (8)),  -- big-endian u64; fixed size on purpose
    manifestDigest  Digest
}

-- How chunk boundaries were found. Readers don't need it; writers that
-- append use it so new chunks line up with old ones.
ChunkingParams ::= SEQUENCE {
    algorithm  ChunkingAlgorithm,
    impl       UTF8String,               -- crate and exact version, e.g. "fastcdc 5.0.0"
    threshold  INTEGER (0..MAX),         -- bytes; smaller files are one chunk
    minSize    INTEGER (1..MAX),
    avgSize    INTEGER (1..MAX),
    maxSize    INTEGER (1..MAX)
}

ChunkingAlgorithm ::= ENUMERATED {
    fastcdc2020 (1),
    ...
}

PrepStep ::= SEQUENCE {
    kind        PrepKind,
    impl        UTF8String,              -- crate and exact version, e.g. "preflate-rs 0.7.6"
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
    impl    UTF8String,                  -- library and exact version
    params  OCTET STRING OPTIONAL        -- e.g. level, window log
}

Codec ::= ENUMERATED {
    stored (0),
    zstd   (1),
    xz     (2),
    openzl (3),
    cmix   (4),                          -- reserved; shelved
    ...
}

END
```

Notes on the format:

- **Why the payload goes last in a blob.** The rest of the blob record is small; the payload can be many GB and is streamed. Lysis writes the payload's tag and length by hand (the length is known because the candidate already sits in a temp file) and copies the bytes. Each record stays plain definite-length DER.
- **Fixed-size trailer.** With SHA-256 and an 8-byte offset field, the trailer's DER encoding always has the same length, so a reader finds it by reading that many bytes from the end. An `INTEGER` offset would change length with its value, which is why the offset is an 8-byte `OCTET STRING` here.
- **Sorted lists.** The manifest's lists are sorted and unique, so the same archive content always encodes to the same bytes and lookups can use binary search. `SEQUENCE OF` with a stated order is used instead of `SET OF`, which would force DER's byte-wise sort.
- **Reading.** Records are decoded with the `der` crate from bounded buffers; blob payloads are streamed. The `der` crate is strict DER with no BER mode, which suits this layout. No need for rasn.
- **Unknown values.** A newer codec or prep kind in an older Lysis gives a clear error ("needs a newer lysis"), never a wrong restore.
- **Exact versions** of preflate-rs and each codec go in the archive, because preflate-rs makes no promise that its corrections format stays stable across versions.
- **Single files** are just archives with one file entry.

## Crates and libraries (checked 2026-12-19)

| Piece | Crate | Status | Licence | Apache-2.0 OK? |
| --- | --- | --- | --- | --- |
| Deflate re-creation | `preflate-rs` 0.7.6 (github.com/microsoft/preflate-rs) | Exists, pure Rust, `forbid(unsafe_code)`, Rust 1.89+. Container crate scans ZIP, PNG, JPEG. Says it runs in production cloud storage. No format-stability promise. | Apache-2.0 | Yes |
| zstd | `zstd` 0.14.5 (with `zstd-safe`, `zstd-sys`) | Mature. Bundled C source builds statically by default; `zstdmt` feature for threads; long-distance matching and window log exposed through `zstd-safe` parameters. | Bindings BSD-3-Clause; C library BSD or GPLv2 (use under BSD) | Yes |
| xz / LZMA2 | `liblzma` 0.4.x (maintained successor to `xz2`) | Exists, can build xz statically. | MIT or Apache-2.0; xz itself 0BSD | Yes |
| OpenZL | upstream facebook/openzl v0.2.0; Rust: `openzl-sys` (third-party raw FFI, binds 0.3.0), `rust-openzl` 0.1.0 | Pre-1.0. C11/C++17 library with a C header. Upstream says API, format and codec set may change; only release-tagged versions are for real use. Bindings tested on x86_64 glibc only. | Upstream BSD; `openzl-sys` MIT or Apache-2.0 | Yes |
| Chunking | `fastcdc` 5.0.0 (released 2026-08-22, about 1.6 million recent downloads) | Pure Rust FastCDC with `ronomon`, `v2016` and `v2020` chunkers; `v2020` has `StreamCDC` over any `Read`, plus an async variant. Same input gives the same cut points. | MIT | Yes |
| DER | `der` 0.8.x with `derive` (RustCrypto) | Mature, widely used. Strict DER only, no BER. | MIT or Apache-2.0 | Yes |
| Hash | `sha2` (RustCrypto) | Mature. | MIT or Apache-2.0 | Yes |
| Parallelism | `std::thread` or `rayon` | Mature. | MIT or Apache-2.0 | Yes |
| cmix (shelved) | none in Rust; C++ program | Very slow, research-grade. | GPL-3.0 | **No if linked.** Only as a separate executable that Lysis runs, if ever. |

Reference engines, not dependencies: `rustic-rs` 0.12.0 (Apache-2.0 or MIT, released 2026-11-17), a restic-compatible backup tool with chunk-level dedup, is a good model for the chunk index; `rdedup` 3.2.1 (MPL-2.0) has had no release since 2021 and its licence would need care if any code were borrowed, so it is only worth reading.

The name `lysis` is free on crates.io today.

## Building for long-term restore

- Static musl binaries for x86_64 and aarch64, built in CI from a tagged commit with `Cargo.lock` committed and dependencies vendored (`cargo vendor`).
- Each binary release, its source tarball (with vendored crates, including the OpenZL and zstd C sources) and this format spec should be stored next to any archive meant to last, so a restore in 10 years doesn't depend on crates.io or GitHub.
- zstd, liblzma and preflate-rs build for musl without trouble. OpenZL's C++17 part on musl is unproven: the prototype needs to try it (zig or a musl C++ toolchain). If it fails, OpenZL is off until it works.

## Risks

1. **OpenZL format churn.** Pre-1.0, third-party bindings, "several years" promise. Mitigation: 10% experimental margin, the option to exclude it, pinned decoder kept with the archive, and a one-off re-pack to zstd or xz later if needed.
2. **preflate-rs corrections format** may change between versions. Mitigation: exact version in the archive and the matching binary kept.
3. **Little gain on already-compressed media.** Mitigation: short-circuit to `stored` so it costs little time.
4. **Memory and time.** zstd ultra with a big window and xz 9e are slow and memory-hungry on multi-GB files. Mitigation: window cap, size-based candidate list, bounded parallelism.
5. **Manifest size.** The manifest is held in memory while writing and reading. Millions of files or chunks make it large. Mitigation: chunk-size floor, and splitting the manifest is possible in a later format version.

## Rough gains by file type

These are typical figures from general experience with these formats, not measurements. A real number needs the prototype and a `lysis stats` run on sample data.

| File type | Expected size reduction | Main driver |
| --- | --- | --- |
| Video and audio (MP4, MOV, MKV, MP3, AAC) | 0 to 2% | Already compressed; stored |
| JPEG photos | 0 to 3% (about 20% would need a JPEG recompressor such as Lepton, a possible later codec) | Already compressed |
| PNG | 10 to 30% | preflate + xz or zstd |
| Office files (docx, xlsx, pptx) | 20 to 50% versus the original file; less when embedded photos dominate | preflate on the ZIP, then xz |
| PDF, text-heavy | 15 to 40% | preflate on FlateDecode streams |
| PDF, scanned or image-heavy | 0 to 5% | Images already compressed |
| Plain text, CSV, logs, code, LaTeX | 70 to 90% (3 to 10 times smaller) | xz or zstd |
| Numeric data (binary arrays, CSV of numbers) | 25 to 60%; OpenZL's own published example went from 7.2 MB to 3.5 MB where zstd -3 reached 5.5 MB | OpenZL where it has a profile |
| Duplicate files | 100% of every copy after the first | Whole-file dedup |

## Project setup and engineering practice

This follows the vln-devsecops `guidance` repository (compliance scaffold, release-please runbook, SCA runbook, bootstrap standard).

- **Layout.** Cargo workspace: `crates/lysis` (library) and `crates/lysis-cli` (binary named `lysis`). Shared version, edition, licence and lints in the workspace `Cargo.toml`; `unsafe_code` is forbidden workspace-wide. Any OpenZL FFI will need its own small crate with that lint relaxed.
- **Toolchain.** CI builds and tests on the latest stable Rust. `rust-version` in `Cargo.toml` stays at 1.89, the oldest release Lysis promises to build with (preflate-rs needs 1.89).
- **Tests first, both kinds.** Every behaviour gets a Gherkin scenario (cucumber-rs, `tests/features/*.feature` in each crate) and unit tests written before the code. Library features cover the round trip, codec selection, the experimental margin and codec exclusion, deduplication, prep reversibility and DER parsing (including corrupt, truncated and appended archives); CLI features cover argument handling and exit codes. Property tests (proptest) for the DER schema and round trip are a likely addition with the prototype.
- **CI** (`ci_rust`): fmt and clippy (`-D warnings`), then on Linux (`x86_64-unknown-linux-musl`, static) and Windows (`x86_64-pc-windows-msvc`, static CRT): unit tests, BDD tests and a release build, with the binaries uploaded as artifacts. The guidance repo's YAML and Markdown lint workflows are included, with the actions updated to their latest releases.
- **Dependency scanning.** SBOM and Grype vulnerability scanning through `vln-devsecops/actions-sca-syft-grype@v1` (baseline on push to `dev`, PR scans, weekly mainline scan), as the SCA runbook describes. SonarQube is left out by choice, though the guidance notes that SonarQube Community Build does analyse Rust.
- **Dependabot.** `cargo` and `github-actions` ecosystems, weekly, with coupled crates grouped (zstd family, RustCrypto DER crates, hashes, preflate, OpenZL, cucumber, tokio) so one is never bumped alone. The guidance repo's Dependabot auto-merge gate is included verbatim; it stays inert until the org's auto-merge GitHub App is installed on this repo.
- **Releases.** release-please, tag-only variant from the runbook (floating `vX` and `vX.Y` tags), triggered on `dev`, one repo-wide version (`simple` release type, bumping `workspace.package.version`). Commits follow Conventional Commits; format changes are breaking unless they only add a codec or prep kind.
- **Bootstrap.** `bootstrap` (Bash, sourced), `Bootstrap.ps1` (PowerShell 7) and a `dot-env` template, per the bootstrap standard.

## Prototype plan (waits for Ronald's yes)

1. Scaffolding (done, in review): workspace, licence, CI, Dependabot, release-please, SCA, bootstrap.
2. DER records with `der` derive: writer, reader, trailer lookup, append, plus round-trip unit tests and an `asn1parse` check.
3. Whole-file dedup, then zstd, xz and stored candidates with the winner rule, the margin, codec exclusion and the round-trip check.
4. preflate-rs prep for ZIP, PNG and gzip; then the PDF stream scanner.
5. Block-level dedup with FastCDC, its options and CLI flags, and append that reuses the recorded parameters.
6. OpenZL behind a feature flag, and the musl C++ build test.
7. A `lysis stats` report on a sample folder, to replace the rough table above with measured numbers.

## Sources

- preflate-rs: <https://github.com/microsoft/preflate-rs> and <https://docs.rs/crate/preflate-rs/latest>
- OpenZL: <https://github.com/facebook/openzl>, <https://github.com/facebook/openzl/releases>, <https://lwn.net/Articles/1053018/>
- openzl-sys: <https://docs.rs/crate/openzl-sys/latest>
- zstd crate: <https://docs.rs/crate/zstd/latest>
- liblzma crate: <https://github.com/Portable-Network-Archive/liblzma-rs>
- der crate: <https://docs.rs/der/=0.8.3/>
- fastcdc crate: <https://github.com/nlfiedler/fastcdc-rs>
