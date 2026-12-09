//! The stable replay of the fuzz targets, shared by the two `cargo test`
//! hosts, which include this file (and [`crate::mutate`]) with `#[path]`:
//!
//! * `crates/fastdpi-policy/tests/fuzz_targets.rs` replays `targets`
//!   (parsers and planner);
//! * `crates/fastdpi/tests/fuzz_targets.rs` replays `runtime` (engine
//!   tables, DNS redirect, control pipe), which needs crates the policy
//!   crate cannot depend on.
//!
//! Every target runs over its seed corpus (`fuzz/corpus/<target>/`) and a
//! few thousand deterministic mutations of every seed. A failing input is
//! saved and the panic names the file.

use crate::mutate;
use std::path::PathBuf;

/// The fuzz crate's directory and where failing inputs go.
pub struct Replay {
    /// `fuzz/`.
    pub fuzz_dir: PathBuf,
    /// Failing inputs are saved here (the test target directory's
    /// `fuzz-failures/`).
    pub failures: PathBuf,
}

/// `FASTDPI_FUZZ_SCALE`: how many times the usual mutations to run.
fn scale() -> usize {
    std::env::var("FASTDPI_FUZZ_SCALE").ok().and_then(|s| s.parse().ok()).unwrap_or(1)
}

/// FNV-1a, to seed the RNG per target and name saved inputs.
pub fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, &b| (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3))
}

impl Replay {
    /// The seeds of a target, sorted by file name.
    pub fn corpus(&self, name: &str) -> Vec<(String, Vec<u8>)> {
        let dir = self.fuzz_dir.join("corpus").join(name);
        let entries = std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
        let mut seeds: Vec<(String, Vec<u8>)> = entries
            .map(|entry| {
                let path = entry.unwrap().path();
                (path.file_name().unwrap().to_string_lossy().into_owned(), std::fs::read(&path).unwrap())
            })
            .collect();
        seeds.sort();
        seeds
    }

    /// Runs `target` over every seed of `name` and `rounds` mutations of
    /// each (times `FASTDPI_FUZZ_SCALE`).
    pub fn replay(&self, name: &str, target: fn(&[u8]), rounds: usize) {
        let seeds = self.corpus(name);
        assert!(!seeds.is_empty(), "fuzz/corpus/{name} has no seeds");
        let material: Vec<Vec<u8>> = seeds.iter().map(|(_, bytes)| bytes.clone()).collect();
        let mut rng = mutate::Rng::new(fnv1a(name.as_bytes()));
        for (file, seed) in &seeds {
            self.run(name, target, seed, &format!("seed {file}"));
            for round in 0..rounds * scale() {
                let input = mutate::mutate(&mut rng, seed, &material);
                self.run(name, target, &input, &format!("mutation {round} of seed {file}"));
            }
        }
    }

    fn run(&self, name: &str, target: fn(&[u8]), input: &[u8], what: &str) {
        let Err(panic) = std::panic::catch_unwind(|| target(input)) else { return };
        let message = panic
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| panic.downcast_ref::<&str>().copied())
            .unwrap_or("non-string panic");
        let file = self.failures.join(format!("{name}-{:016x}.bin", fnv1a(input)));
        let saved = std::fs::create_dir_all(&self.failures).and_then(|()| std::fs::write(&file, input));
        let saved = match saved {
            Ok(()) => format!("saved as {}; reproduce with `cargo +nightly fuzz run {name} <file>`", file.display()),
            Err(e) => format!("not saved: {e}"),
        };
        panic!("fuzz target {name} failed on {what} ({} bytes, {saved}): {message}", input.len());
    }

    /// Checks that the targets of `module` (`names`) are exactly the
    /// `fuzz_targets/<name>.rs` files that run `fastdpi_fuzz::<module>::*`,
    /// that each has a `[[bin]]` and seeds, and that every corpus directory
    /// belongs to a target.
    pub fn check_wiring(&self, module: &str, names: &[&str]) {
        let mut names = names.to_vec();
        names.sort_unstable();
        let mut files = Vec::new();
        let mut mine = Vec::new();
        for entry in std::fs::read_dir(self.fuzz_dir.join("fuzz_targets")).unwrap() {
            let path = entry.unwrap().path();
            let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
            let source = std::fs::read_to_string(&path).unwrap();
            // `fastdpi_fuzz::<module>::<target>(data)`
            let call =
                source.split("fastdpi_fuzz::").skip(1).last().unwrap_or_else(|| panic!("{stem}.rs runs no target"));
            let (runs_module, rest) = call.split_once("::").unwrap_or_else(|| panic!("{stem}.rs: {call}"));
            assert!(rest.starts_with(&format!("{stem}(data)")), "{stem}.rs runs another target");
            if runs_module == module {
                mine.push(stem.clone());
            }
            files.push(stem);
        }
        mine.sort_unstable();
        assert_eq!(mine, names, "fuzz/fuzz_targets/*.rs running fastdpi_fuzz::{module} and its ALL differ");

        let manifest = std::fs::read_to_string(self.fuzz_dir.join("Cargo.toml")).unwrap().replace("\r\n", "\n");
        for name in &names {
            let entry = format!("name = \"{name}\"\npath = \"fuzz_targets/{name}.rs\"");
            assert!(manifest.contains(&entry), "fuzz/Cargo.toml has no [[bin]] {name}");
            assert!(!self.corpus(name).is_empty(), "fuzz/corpus/{name} is empty");
        }
        let mut dirs: Vec<String> = std::fs::read_dir(self.fuzz_dir.join("corpus"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        dirs.sort_unstable();
        files.sort_unstable();
        assert_eq!(dirs, files, "fuzz/corpus has a directory for a target that does not exist");
    }

    /// Replaces the seeds of `name` with `seeds`.
    /// Inputs that once crashed a target (`crash-*`, kept from the fuzzer's
    /// artifacts) are regression seeds no fixture produces: they stay.
    pub fn write_corpus(&self, name: &str, seeds: Vec<(String, Vec<u8>)>) {
        let dir = self.fuzz_dir.join("corpus").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            if !entry.file_name().to_string_lossy().starts_with("crash-") {
                let _ = std::fs::remove_file(entry.path());
            }
        }
        for (file, bytes) in seeds {
            std::fs::write(dir.join(file), bytes).unwrap();
        }
    }
}
