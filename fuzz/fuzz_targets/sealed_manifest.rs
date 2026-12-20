#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| lysis_fuzz::sealed_manifest(data));
