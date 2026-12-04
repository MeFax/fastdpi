#![no_main]

// Body: fastdpi_fuzz::runtime::engine_initials (replayed on stable by `cargo test`).
libfuzzer_sys::fuzz_target!(|data: &[u8]| fastdpi_fuzz::runtime::engine_initials(data));
