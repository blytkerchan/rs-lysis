# rs-lysis

Lysis is a per-file best-compressor archiver for long-term storage. For each
file it undoes compression that's already inside it (for example the deflate
streams in PDFs, PNGs and Office files), tries several compressors, keeps the
smallest result, checks that the result restores to the exact original, and
writes it in a self-describing DER container.

Status: scaffolding. The design is in [`docs/design.md`](docs/design.md); the
prototype hasn't started yet.

## Building

```bash
cp dot-env .env
source ./bootstrap          # or: pwsh -File ./Bootstrap.ps1 on Windows
cargo test                  # unit and BDD tests
cargo build --release
```

Linux release builds are static (`x86_64-unknown-linux-musl`), Windows builds
use the static CRT, so the binaries keep working long after they were built.

## Contributing

Tests first (BDD and TDD), Conventional Commits. See
[`CONTRIBUTING.md`](CONTRIBUTING.md).

## Licence

Apache-2.0. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
