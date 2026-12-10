#![no_main]

// Body: fastdpi_fuzz::targets::hop_cache (replayed on stable by `cargo test`).
libfuzzer_sys::fuzz_target!(|data: &[u8]| fastdpi_fuzz::targets::hop_cache(data));
