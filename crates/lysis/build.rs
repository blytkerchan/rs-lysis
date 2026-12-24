//! Records the version of the xz library that `liblzma-sys` builds, so
//! archives can name it in each xz blob's `CodecInfo`. The `liblzma` crate
//! has no safe way to ask at run time, and this crate forbids `unsafe`.

use std::env;
use std::fs;
use std::path::Path;

fn main() {
    println!("cargo:rerun-if-env-changed=DEP_LZMA_INCLUDE");
    let include = env::var("DEP_LZMA_INCLUDE")
        .expect("liblzma-sys builds xz itself (feature \"static\") and reports its include dir");
    let header = Path::new(&include).join("lzma").join("version.h");
    println!("cargo:rerun-if-changed={}", header.display());
    let text = fs::read_to_string(&header).expect("lzma/version.h is readable");
    let part = |name: &str| {
        text.lines()
            .find_map(|l| {
                let mut w = l.split_whitespace();
                (w.next() == Some("#define") && w.next() == Some(name))
                    .then(|| w.next().map(str::to_owned))
                    .flatten()
            })
            .unwrap_or_else(|| panic!("{name} in {}", header.display()))
            .trim_end_matches(|c: char| !c.is_ascii_digit())
            .to_owned()
    };
    println!(
        "cargo:rustc-env=LYSIS_XZ_VERSION={}.{}.{}",
        part("LZMA_VERSION_MAJOR"),
        part("LZMA_VERSION_MINOR"),
        part("LZMA_VERSION_PATCH")
    );
}
