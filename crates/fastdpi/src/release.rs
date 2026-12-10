//! What a fastdpi release is, and how `fastdpi update` checks one. In the
//! library so the release tool (`examples/release-sign.rs`) signs and
//! verifies with the very code the program uses. Not an API.
//!
//! A release is a GitHub release of [`REPOSITORY`] tagged `v<version>` with
//! three assets:
//!
//! * `fastdpi-<version>-x86_64-pc-windows-msvc.zip` ([`archive_name`]):
//!   `fastdpi.exe`, the licenses and the README at the top of the archive.
//!   WinDivert is not in it: the engine downloads its pinned release itself.
//! * `SHA256SUMS`: one line per asset, `<sha256 in hex>  <file name>`, as
//!   `sha256sum` writes it.
//! * `SHA256SUMS.sig`: one line, `fastdpi-signature-v1 <key id> <signature>`:
//!   the Ed25519 signature of the exact bytes of `SHA256SUMS`, in hex, by
//!   the key whose id ([`key_id`]) is given. Only the keys in
//!   [`RELEASE_KEYS`] are accepted.
//!
//! The version is part of the signed archive name, so a signed
//! `SHA256SUMS` of an older release cannot pass for a newer one.

use ring::signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::fmt;
use std::io::Read as _;

/// Where releases are published.
pub const REPOSITORY: &str = "MeFax/fastdpi";
/// The only target releases are built for.
pub const TARGET: &str = "x86_64-pc-windows-msvc";
/// The checksum file of a release.
pub const SUMS: &str = "SHA256SUMS";
/// The signature of [`SUMS`].
pub const SIGNATURE: &str = "SHA256SUMS.sig";
/// The program inside the archive.
pub const EXE: &str = "fastdpi.exe";
/// First word of [`SIGNATURE`]: the format, so that a later one can differ.
pub const SIGNATURE_FORMAT: &str = "fastdpi-signature-v1";

/// The public Ed25519 keys (hex) whose signatures `fastdpi update` accepts.
/// A new key is added here a release before releases are signed with it,
/// and a retired key removed; the private keys never enter the repository.
pub const RELEASE_KEYS: &[&str] = &[
    // Key id 73579b5f021c589e, since v0.1.0.
    "5eb6551ac40e9e47fc1a48462f08e1c9d941315658e246fc0d37c6d32c8738f5",
];

/// Upper bounds for what is downloaded or read; real files are far smaller.
pub const MAX_SUMS: u64 = 64 * 1024;
pub const MAX_SIGNATURE: u64 = 1024;
pub const MAX_ARCHIVE: u64 = 64 * 1024 * 1024;
const MAX_EXE: u64 = 64 * 1024 * 1024;

/// Why a release is not accepted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReleaseError {
    #[error("{SIGNATURE} is not a fastdpi release signature")]
    SignatureFormat,
    #[error("{SIGNATURE} is signed with key {0}, which this build does not know")]
    UnknownKey(String),
    #[error("the signature of {SUMS} does not verify")]
    BadSignature,
    #[error("{SUMS} line {0} is not `<sha256>  <file name>`")]
    SumsFormat(usize),
    #[error("{SUMS} lists {0} twice")]
    Duplicate(String),
    #[error("{SUMS} lists no archive for {TARGET}")]
    NoArchive,
    #[error("{SUMS} lists more than one archive for {TARGET}")]
    SeveralArchives,
    #[error("{0} does not match its checksum in {SUMS}")]
    Checksum(String),
    #[error("the archive is not usable: {0}")]
    Archive(String),
}

/// A version as releases are tagged: `MAJOR.MINOR.PATCH`, optionally with
/// a pre-release (`-rc.1`), compared by semantic-versioning precedence.
/// Build metadata (`+…`) is accepted and ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    core: [u64; 3],
    pre: Vec<String>,
}

impl Version {
    pub fn parse(text: &str) -> Option<Version> {
        let text = text.split_once('+').map_or(text, |(version, _build)| version);
        let (core, pre) = match text.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (text, None),
        };
        let mut numbers = core.split('.').map(number);
        let core = [numbers.next()??, numbers.next()??, numbers.next()??];
        if numbers.next().is_some() {
            return None;
        }
        let pre = match pre {
            None => Vec::new(),
            Some(pre) => {
                let ids: Vec<String> = pre.split('.').map(str::to_string).collect();
                let valid = |id: &String| {
                    !id.is_empty()
                        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                        && (!id.bytes().all(|b| b.is_ascii_digit()) || number(id).is_some())
                };
                if !ids.iter().all(valid) {
                    return None;
                }
                ids
            }
        };
        Some(Version { core, pre })
    }

    /// The version of a release tag, which must be `v<version>` exactly
    /// (it goes into download URLs).
    pub fn from_tag(tag: &str) -> Option<Version> {
        let version = Version::parse(tag.strip_prefix('v')?)?;
        (format!("v{version}") == tag).then_some(version)
    }
}

/// A numeric version part: digits, without a leading zero.
fn number(text: &str) -> Option<u64> {
    let digits = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    (digits && (text == "0" || !text.starts_with('0'))).then(|| text.parse().ok()).flatten()
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.core.cmp(&other.core).then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
            (true, true) => Ordering::Equal,
            // A pre-release comes before the release itself.
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => {
                for (a, b) in self.pre.iter().zip(&other.pre) {
                    let order = match (number(a), number(b)) {
                        (Some(a), Some(b)) => a.cmp(&b),
                        (Some(_), None) => Ordering::Less,
                        (None, Some(_)) => Ordering::Greater,
                        (None, None) => a.cmp(b),
                    };
                    if order != Ordering::Equal {
                        return order;
                    }
                }
                self.pre.len().cmp(&other.pre.len())
            }
        })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [major, minor, patch] = self.core;
        write!(f, "{major}.{minor}.{patch}")?;
        if !self.pre.is_empty() {
            write!(f, "-{}", self.pre.join("."))?;
        }
        Ok(())
    }
}

/// The version of this build.
pub fn current() -> Version {
    Version::parse(env!("CARGO_PKG_VERSION")).expect("the package version is a valid version")
}

/// The name of the archive of `version`.
pub fn archive_name(version: &Version) -> String {
    format!("fastdpi-{version}-{TARGET}.zip")
}

/// The version an archive name ([`archive_name`]) is for.
fn archive_version(name: &str) -> Option<Version> {
    let version = Version::parse(name.strip_prefix("fastdpi-")?.strip_suffix(&format!("-{TARGET}.zip"))?)?;
    (archive_name(&version) == name).then_some(version)
}

/// One line of `SHA256SUMS`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SumsEntry {
    pub name: String,
    pub sha256: [u8; 32],
}

/// Parses `SHA256SUMS`: `<64 hex digits>`, two spaces (or a space and `*`,
/// the binary-mode mark), a plain file name; empty lines are skipped.
pub fn parse_sums(text: &[u8]) -> Result<Vec<SumsEntry>, ReleaseError> {
    let text = std::str::from_utf8(text).map_err(|_| ReleaseError::SumsFormat(1))?;
    let mut entries: Vec<SumsEntry> = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let bad = || ReleaseError::SumsFormat(index + 1);
        if line.trim().is_empty() {
            continue;
        }
        let (hash, rest) = line.split_at_checked(64).ok_or_else(bad)?;
        let name = rest.strip_prefix("  ").or_else(|| rest.strip_prefix(" *")).ok_or_else(bad)?;
        let plain = !name.is_empty() && !name.contains(['/', '\\', ':']) && name.trim() == name;
        let mut sha256 = [0u8; 32];
        if !plain || hash.bytes().any(|b| b.is_ascii_uppercase()) || hex::decode_to_slice(hash, &mut sha256).is_err() {
            return Err(bad());
        }
        if entries.iter().any(|e| e.name.eq_ignore_ascii_case(name)) {
            return Err(ReleaseError::Duplicate(name.to_string()));
        }
        entries.push(SumsEntry { name: name.to_string(), sha256 });
    }
    Ok(entries)
}

/// The id of a public key in [`SIGNATURE`]: the first 8 bytes of its
/// SHA-256, in hex.
pub fn key_id(public_key: &[u8]) -> String {
    hex::encode(&Sha256::digest(public_key)[..8])
}

/// The [`SIGNATURE`] file that signs `sums` with `key`.
pub fn sign(key: &Ed25519KeyPair, sums: &[u8]) -> String {
    let id = key_id(key.public_key().as_ref());
    format!("{SIGNATURE_FORMAT} {id} {}\n", hex::encode(key.sign(sums).as_ref()))
}

/// Checks that `signature` (the [`SIGNATURE`] file) signs exactly `sums`
/// with one of `keys` (public keys in hex, such as [`RELEASE_KEYS`]).
pub fn verify_signature(sums: &[u8], signature: &[u8], keys: &[&str]) -> Result<(), ReleaseError> {
    let text = std::str::from_utf8(signature).map_err(|_| ReleaseError::SignatureFormat)?;
    let fields: Vec<&str> = text.split_ascii_whitespace().collect();
    let [format, id, signature] = fields[..] else { return Err(ReleaseError::SignatureFormat) };
    let mut raw = [0u8; 64];
    if format != SIGNATURE_FORMAT || id.len() != 16 || hex::decode_to_slice(signature, &mut raw).is_err() {
        return Err(ReleaseError::SignatureFormat);
    }
    let key = keys
        .iter()
        .filter_map(|key| hex::decode(key).ok())
        .find(|key| key_id(key).eq_ignore_ascii_case(id))
        .ok_or_else(|| ReleaseError::UnknownKey(id.to_string()))?;
    UnparsedPublicKey::new(&ED25519, key).verify(sums, &raw).map_err(|_| ReleaseError::BadSignature)
}

/// A release as its signed `SHA256SUMS` describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub version: Version,
    /// The archive's file name ([`archive_name`]).
    pub archive: String,
    pub sha256: [u8; 32],
}

/// The release that `sums`, signed by `signature` with one of `keys`,
/// describes: its one archive for [`TARGET`].
pub fn verified_release(sums: &[u8], signature: &[u8], keys: &[&str]) -> Result<Release, ReleaseError> {
    verify_signature(sums, signature, keys)?;
    let mut archives = parse_sums(sums)?.into_iter().filter_map(|entry| {
        archive_version(&entry.name).map(|version| Release { version, archive: entry.name, sha256: entry.sha256 })
    });
    let release = archives.next().ok_or(ReleaseError::NoArchive)?;
    if archives.next().is_some() {
        return Err(ReleaseError::SeveralArchives);
    }
    Ok(release)
}

/// Checks the bytes of the archive of `release` against its checksum.
pub fn check_archive(release: &Release, archive: &[u8]) -> Result<(), ReleaseError> {
    if Sha256::digest(archive).as_slice() == release.sha256 {
        Ok(())
    } else {
        Err(ReleaseError::Checksum(release.archive.clone()))
    }
}

/// `fastdpi.exe` from the top of a release archive.
pub fn extract_exe(archive: &[u8]) -> Result<Vec<u8>, ReleaseError> {
    let error = |e: &dyn fmt::Display| ReleaseError::Archive(e.to_string());
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(archive)).map_err(|e| error(&e))?;
    let name = zip
        .file_names()
        .find(|name| name.eq_ignore_ascii_case(EXE))
        .map(str::to_string)
        .ok_or_else(|| ReleaseError::Archive(format!("{EXE} is missing")))?;
    let entry = zip.by_name(&name).map_err(|e| error(&e))?;
    let mut exe = Vec::new();
    // The zip reader checks the entry's CRC-32 when it reaches the end.
    entry.take(MAX_EXE + 1).read_to_end(&mut exe).map_err(|e| error(&e))?;
    if exe.len() as u64 > MAX_EXE || !exe.starts_with(b"MZ") {
        return Err(ReleaseError::Archive(format!("{EXE} is not a Windows program")));
    }
    Ok(exe)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use std::io::Write as _;

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap_or_else(|| panic!("{text} parses"))
    }

    fn key() -> Ed25519KeyPair {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
    }

    fn public(key: &Ed25519KeyPair) -> String {
        hex::encode(key.public_key().as_ref())
    }

    fn archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (name, data) in entries {
            writer.start_file(*name, zip::write::SimpleFileOptions::default()).unwrap();
            writer.write_all(data).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    fn sums_line(name: &str, data: &[u8]) -> String {
        format!("{}  {name}\n", hex::encode(Sha256::digest(data)))
    }

    #[test]
    fn the_embedded_keys_are_ed25519_public_keys() {
        assert!(!RELEASE_KEYS.is_empty());
        for key in RELEASE_KEYS {
            assert_eq!(hex::decode(key).unwrap().len(), 32, "{key}");
        }
        assert_eq!(key_id(&hex::decode(RELEASE_KEYS[0]).unwrap()), "73579b5f021c589e", "as the comment says");
        assert!(current() >= v("0.1.0"));
    }

    #[test]
    fn versions_compare_by_semver_precedence() {
        let ordered = [
            "0.1.0",
            "0.1.1",
            "0.2.0-alpha",
            "0.2.0-alpha.1",
            "0.2.0-alpha.beta",
            "0.2.0-beta.2",
            "0.2.0-beta.11",
            "0.2.0-rc.1",
            "0.2.0",
            "0.10.0",
            "1.0.0",
        ];
        for pair in ordered.windows(2) {
            assert!(v(pair[0]) < v(pair[1]), "{} < {}", pair[0], pair[1]);
            assert!(v(pair[1]) > v(pair[0]));
        }
        assert_eq!(v("1.2.3+build.5"), v("1.2.3"));
        assert_eq!(v("1.2.3-rc.1").to_string(), "1.2.3-rc.1");
        for bad in
            ["", "1", "1.2", "1.2.3.4", "01.2.3", "1.2.x", "1.2.3-", "1.2.3-a..b", "1.2.3-01", "v1.2.3", " 1.2.3"]
        {
            assert_eq!(Version::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn tags_are_v_and_the_version_exactly() {
        assert_eq!(Version::from_tag("v0.2.0"), Some(v("0.2.0")));
        assert_eq!(Version::from_tag("v0.2.0-rc.1"), Some(v("0.2.0-rc.1")));
        for bad in ["0.2.0", "v0.2.0+x", "v0.2.0/../../x", "V0.2.0", "release-0.2.0"] {
            assert_eq!(Version::from_tag(bad), None, "{bad}");
        }
    }

    #[test]
    fn archive_names_carry_the_version() {
        let name = archive_name(&v("0.2.0"));
        assert_eq!(name, "fastdpi-0.2.0-x86_64-pc-windows-msvc.zip");
        assert_eq!(archive_version(&name), Some(v("0.2.0")));
        assert_eq!(archive_version("fastdpi-0.2.0-aarch64-pc-windows-msvc.zip"), None);
        assert_eq!(archive_version("fastdpi-0.2.0+x-x86_64-pc-windows-msvc.zip"), None);
    }

    #[test]
    fn sums_files_are_parsed_strictly() {
        let hash = "a".repeat(64);
        let entries = parse_sums(format!("{hash}  a.zip\r\n\n{hash} *b.txt\n").as_bytes()).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!((entries[0].name.as_str(), entries[0].sha256), ("a.zip", [0xaa; 32]));
        assert_eq!(entries[1].name, "b.txt");
        assert_eq!(parse_sums(b"").unwrap(), []);
        for (bad, line) in [
            (format!("{hash} a.zip"), 1),
            (format!("{}  a.zip", "a".repeat(63)), 1),
            (format!("{}  a.zip", "A".repeat(64)), 1),
            (format!("{}  a.zip", "g".repeat(64)), 1),
            (format!("{hash}  a.zip\n{hash}  ../a.zip"), 2),
            (format!("{hash}  dir\\a.zip"), 1),
            (format!("{hash}  "), 1),
        ] {
            assert_eq!(parse_sums(bad.as_bytes()), Err(ReleaseError::SumsFormat(line)), "{bad}");
        }
        assert_eq!(
            parse_sums(format!("{hash}  a.zip\n{hash}  A.ZIP\n").as_bytes()),
            Err(ReleaseError::Duplicate("A.ZIP".into()))
        );
        assert_eq!(parse_sums(&[0xff, 0xfe]), Err(ReleaseError::SumsFormat(1)));
    }

    #[test]
    fn signatures_verify_only_the_signed_bytes_with_a_known_key() {
        let key = key();
        let keys = [public(&key)];
        let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
        let sums = sums_line(&archive_name(&v("0.2.0")), b"zip");
        let signature = sign(&key, sums.as_bytes());
        assert!(signature.starts_with(&format!("{SIGNATURE_FORMAT} {} ", key_id(key.public_key().as_ref()))));
        verify_signature(sums.as_bytes(), signature.as_bytes(), &keys).unwrap();
        // CRLF line ends and trailing space in the signature file are fine.
        verify_signature(sums.as_bytes(), signature.replace('\n', " \r\n").as_bytes(), &keys).unwrap();

        // Changed contents, another key, a key this build does not know.
        let bad = |sums: &[u8], signature: &str, keys: &[&str]| verify_signature(sums, signature.as_bytes(), keys);
        assert_eq!(bad(sums.replace("0.2.0", "0.3.0").as_bytes(), &signature, &keys), Err(ReleaseError::BadSignature));
        let other = self::key();
        let forged = sign(&other, sums.as_bytes());
        let id = key_id(other.public_key().as_ref());
        assert_eq!(bad(sums.as_bytes(), &forged, &keys), Err(ReleaseError::UnknownKey(id.clone())));
        // Another key's signature under the known key's id.
        let relabelled = forged.replace(&id, &key_id(key.public_key().as_ref()));
        assert_eq!(bad(sums.as_bytes(), &relabelled, &keys), Err(ReleaseError::BadSignature));
        assert!(matches!(bad(sums.as_bytes(), &signature, &[]), Err(ReleaseError::UnknownKey(_))));
        assert_eq!(
            bad(sums.as_bytes(), &signature, RELEASE_KEYS).unwrap_err(),
            ReleaseError::UnknownKey(key_id(key.public_key().as_ref()))
        );

        // Truncated, padded, garbled or of another format.
        let trimmed = signature.trim_end();
        for broken in [
            &trimmed[..trimmed.len() - 2],
            &format!("{trimmed}00"),
            &trimmed.replace(SIGNATURE_FORMAT, "fastdpi-signature-v2"),
            &format!("{trimmed} extra"),
            "",
            &trimmed[..SIGNATURE_FORMAT.len() + 10],
        ] {
            assert_eq!(bad(sums.as_bytes(), broken, &keys), Err(ReleaseError::SignatureFormat), "{broken}");
        }
        assert_eq!(verify_signature(sums.as_bytes(), &[0xff], &keys), Err(ReleaseError::SignatureFormat));
    }

    #[test]
    fn a_verified_release_is_its_one_archive_for_the_target() {
        let key = key();
        let keys = [public(&key)];
        let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
        let zip = archive(&[(EXE, b"MZ program"), ("README.md", b"readme")]);
        let name = archive_name(&v("0.2.0"));
        let sums = format!("{}{}", sums_line(&name, &zip), sums_line("notes.txt", b"notes"));
        let release = verified_release(sums.as_bytes(), sign(&key, sums.as_bytes()).as_bytes(), &keys).unwrap();
        assert_eq!(release.version, v("0.2.0"));
        assert_eq!(release.archive, name);
        check_archive(&release, &zip).unwrap();
        assert_eq!(extract_exe(&zip).unwrap(), b"MZ program");
        let mut tampered = zip.clone();
        tampered[0] ^= 1;
        assert_eq!(check_archive(&release, &tampered), Err(ReleaseError::Checksum(name.clone())));

        let signed = |sums: &str| verified_release(sums.as_bytes(), sign(&key, sums.as_bytes()).as_bytes(), &keys);
        assert_eq!(signed(&sums_line("notes.txt", b"x")), Err(ReleaseError::NoArchive));
        let two = format!("{}{}", sums_line(&name, &zip), sums_line(&archive_name(&v("0.3.0")), &zip));
        assert_eq!(signed(&two), Err(ReleaseError::SeveralArchives));
        // The signature is checked before anything else is believed.
        assert_eq!(
            verified_release(two.as_bytes(), sign(&key, sums.as_bytes()).as_bytes(), &keys),
            Err(ReleaseError::BadSignature)
        );
    }

    #[test]
    fn archives_must_hold_a_program() {
        assert!(matches!(extract_exe(b"not a zip"), Err(ReleaseError::Archive(_))));
        let missing = archive(&[("README.md", b"readme")]);
        assert_eq!(extract_exe(&missing), Err(ReleaseError::Archive(format!("{EXE} is missing"))));
        let nested = archive(&[("dir/fastdpi.exe", b"MZ")]);
        assert!(extract_exe(&nested).is_err());
        let text = archive(&[(EXE, b"#!/bin/sh")]);
        assert!(matches!(extract_exe(&text), Err(ReleaseError::Archive(_))));
    }
}
