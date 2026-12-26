#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| lysis_fuzz::preflate_pdf_forward(data));
