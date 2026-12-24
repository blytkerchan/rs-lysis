#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| lysis_fuzz::plugin_manifest(data));
