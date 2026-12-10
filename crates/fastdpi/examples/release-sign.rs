//! The release key and signature, for `scripts/release.ps1` (see
//! CONTRIBUTING.md). Not part of the `fastdpi` program.
//!
//! ```text
//! cargo run --example release-sign -- keygen DIR       new key: DIR\release-ed25519.pk8, public key printed
//! cargo run --example release-sign -- sign KEY SUMS    writes SUMS.sig, signed with the PKCS#8 key file KEY
//! cargo run --example release-sign -- verify DIR       checks DIR\SHA256SUMS(.sig) and the archive as `fastdpi update` does
//! ```
//!
//! The private key never enters the repository; only its public half goes
//! into `RELEASE_KEYS` (`src/release.rs`).

use fastdpi::release;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use std::path::Path;
use std::process::ExitCode;

const KEY_FILE: &str = "release-ed25519.pk8";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args[..] {
        ["keygen", dir] => keygen(Path::new(dir)),
        ["sign", key, sums] => sign(Path::new(key), Path::new(sums)),
        ["verify", dir] => verify(Path::new(dir)),
        _ => Err("usage: release-sign keygen DIR | sign KEY SUMS | verify DIR".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

type Result<T = ()> = std::result::Result<T, String>;

fn read(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// A new key in `dir\release-ed25519.pk8` (never over an existing one).
fn keygen(dir: &Path) -> Result {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|e| e.to_string())?;
    let key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|e| e.to_string())?;
    let path = dir.join(KEY_FILE);
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut file = std::fs::File::create_new(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    std::io::Write::write_all(&mut file, pkcs8.as_ref()).map_err(|e| format!("{}: {e}", path.display()))?;
    let public = key.public_key().as_ref();
    println!("private key: {}", path.display());
    println!("public key:  {}", hex::encode(public));
    println!("key id:      {}", release::key_id(public));
    println!("add the public key to RELEASE_KEYS in crates/fastdpi/src/release.rs");
    Ok(())
}

/// Writes `<sums>.sig` for the file `sums`.
fn sign(key: &Path, sums: &Path) -> Result {
    let key = Ed25519KeyPair::from_pkcs8(&read(key)?).map_err(|e| format!("{}: {e}", key.display()))?;
    let id = release::key_id(key.public_key().as_ref());
    if !release::RELEASE_KEYS.iter().any(|known| *known == hex::encode(key.public_key())) {
        return Err(format!("key {id} is not in RELEASE_KEYS: `fastdpi update` would refuse the release"));
    }
    let signature = sums.with_file_name(release::SIGNATURE);
    std::fs::write(&signature, release::sign(&key, &read(sums)?)).map_err(|e| e.to_string())?;
    println!("signed {} with key {id}: {}", sums.display(), signature.display());
    Ok(())
}

/// Checks a release folder the way `fastdpi update` checks a download.
fn verify(dir: &Path) -> Result {
    let sums = read(&dir.join(release::SUMS))?;
    let signature = read(&dir.join(release::SIGNATURE))?;
    let found = release::verified_release(&sums, &signature, release::RELEASE_KEYS).map_err(|e| e.to_string())?;
    let archive = read(&dir.join(&found.archive))?;
    release::check_archive(&found, &archive).map_err(|e| e.to_string())?;
    let exe = release::extract_exe(&archive).map_err(|e| e.to_string())?;
    println!("ok: {} (fastdpi v{}, {} bytes of {})", found.archive, found.version, exe.len(), release::EXE);
    Ok(())
}
