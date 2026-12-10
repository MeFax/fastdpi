//! The release key and signature, for `scripts/release.ps1` (see
//! CONTRIBUTING.md). Not part of the `fastdpi` program.
//!
//! ```text
//! cargo run --example release-sign -- keygen        new key: PKCS#8 in hex on stdout, public key on stderr
//! cargo run --example release-sign -- sign SUMS     writes SUMS.sig, with the PKCS#8 key read in hex from stdin
//! cargo run --example release-sign -- verify DIR    checks DIR\SHA256SUMS(.sig) and the archive as `fastdpi update` does
//! ```
//!
//! The private key never touches the disk here: `release.ps1` keeps it
//! encrypted with DPAPI and pipes it in. Only its public half goes into
//! `RELEASE_KEYS` (`src/release.rs`).

use fastdpi::release;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use std::io::Read as _;
use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args[..] {
        ["keygen"] => keygen(),
        ["sign", sums] => sign(Path::new(sums)),
        ["verify", dir] => verify(Path::new(dir)),
        _ => Err("usage: release-sign keygen | sign SUMS | verify DIR".into()),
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

/// A new key: its PKCS#8 document in hex on stdout, for the caller to
/// encrypt; the public key on stderr.
fn keygen() -> Result {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|e| e.to_string())?;
    let key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|e| e.to_string())?;
    let public = key.public_key().as_ref();
    eprintln!("public key: {}", hex::encode(public));
    eprintln!("key id:     {}", release::key_id(public));
    eprintln!("add the public key to RELEASE_KEYS in crates/fastdpi/src/release.rs");
    println!("{}", hex::encode(pkcs8.as_ref()));
    Ok(())
}

/// Writes `<sums>.sig` for the file `sums`, with the key from stdin.
fn sign(sums: &Path) -> Result {
    let mut text = String::new();
    std::io::stdin().read_to_string(&mut text).map_err(|e| format!("cannot read the key from stdin: {e}"))?;
    // A PowerShell pipe may start with a byte order mark.
    let text = text.trim().trim_start_matches('\u{feff}');
    let pkcs8 = hex::decode(text).map_err(|_| "stdin holds no key in hex".to_string())?;
    let key = Ed25519KeyPair::from_pkcs8(&pkcs8).map_err(|e| format!("not an Ed25519 key: {e}"))?;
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
