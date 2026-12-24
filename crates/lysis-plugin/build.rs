//! Records the target triple, which signed plugin manifests use to name each
//! platform's binary.

fn main() {
    let target = std::env::var("TARGET").expect("cargo sets TARGET");
    println!("cargo:rustc-env=LYSIS_TARGET={target}");
    println!("cargo:rerun-if-changed=build.rs");
}
