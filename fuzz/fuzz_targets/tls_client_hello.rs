#![no_main]

// Body: fastdpi_fuzz::targets::tls_client_hello (replayed on stable by `cargo test`).
libfuzzer_sys::fuzz_target!(|data: &[u8]| fastdpi_fuzz::targets::tls_client_hello(data));
