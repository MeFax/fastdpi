#![no_main]

// Body: fastdpi_fuzz::runtime::control_pipe (replayed on stable by `cargo test`).
libfuzzer_sys::fuzz_target!(|data: &[u8]| fastdpi_fuzz::runtime::control_pipe(data));
