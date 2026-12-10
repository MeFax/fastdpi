# Contributing

## Checks

A change must pass these on the default toolchain:

```text
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

CI runs them on Windows, checks the workspace with Rust 1.88 (the minimum
supported version), runs the portable crates' tests on Linux, runs the
live WinDivert test (below) on an elevated Windows runner and fuzzes every
target for a minute.

## Fuzzing

`fuzz/` holds [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz)
targets for everything fastdpi parses from the network or the user, for
the planner, and for the engine's state machines on the packet path:

| Target | Covers |
|---|---|
| `packet` | IPv4/IPv6/TCP/UDP parsing and every packet mutator |
| `tls_client_hello` | ClientHello parsing, the SNI rewrite and record split used for fakes |
| `tls_server_hello` | ServerHello parsing (the sniffer) |
| `tls_reassembly` | a ClientHello arriving segment by segment, and split into records |
| `quic_initial` | raw QUIC Initials, one datagram or several (`parse_initials`) |
| `quic_crypto` | decrypted Initial frames, sealed with the real keys, over up to four datagrams |
| `http` | HTTP request and response heads, the Host tampering actions |
| `dns` | DNS queries and responses |
| `strategy` | the strategy language, then the planner on a TLS, HTTP or QUIC packet |
| `profile` | profile TOML: parsing, validation, serialization, `extends` |
| `hostlist` | host list files, matching, host normalization |
| `hop_cache` | the `ttl=auto` hop estimates: SYN-ACKs confirmed only by the client's answer, forged ones and floods of them, retransmissions, timeouts |
| `engine_flights` | TCP first-flight reassembly: segments in any order, with any sequence numbers and lengths, repeats, timeouts; then `fit` on a plan for the flight |
| `engine_initials` | grouping of QUIC Initials whose hello spans datagrams, and the decisions that follow |
| `engine_dns` | the DNS redirect: queries rewritten to the upstream, answers restored to the server the client asked |
| `engine_pipeline` | the whole per-packet path under built-in profiles: TLS and HTTP segments, QUIC Initials, DNS, the server's packets and arbitrary ones, in both directions, what the sniffer sees, passive-DPI dropping; every byte of the client's goes out, nothing the server takes is not the client's |
| `control_pipe` | the control pipe's line reader and message decoding, both ends |

The targets assert what the engine relies on (offsets inside the payload,
a valid hello never refused while it is incomplete, the planner sending
exactly the original stream, every held packet released once and
unchanged, an answer restored to the server that was asked, ...), not
only the absence of panics. The engine targets reach its private tables
through the hidden `fastdpi_engine::fuzzing` module, and `control_pipe`
uses the command's library (`fastdpi::ipc`).

Their bodies are plain functions in `fuzz/src/targets.rs` and
`fuzz/src/runtime.rs`, so `cargo test` also replays every target on
stable, over its seed corpus and a few thousand deterministic mutations of
every seed (`crates/fastdpi-policy/tests/fuzz_targets.rs` and
`crates/fastdpi/tests/fuzz_targets.rs`, a few seconds each, sharing
`fuzz/src/replay.rs`). Set `FASTDPI_FUZZ_SCALE=50` for fifty times as many
mutations. A failing input is saved under `target/tmp/fuzz-failures/`.

Coverage-guided fuzzing needs a nightly toolchain and cargo-fuzz, on Linux
or macOS:

```text
cargo install cargo-fuzz
cargo +nightly fuzz run strategy -- -max_total_time=600
cargo +nightly fuzz run strategy fuzz/artifacts/strategy/crash-<hash>   # reproduce
```

CI gives every target 60 seconds and uploads the crashing inputs as the
`fuzz-artifacts` artifact. The seeds in `fuzz/corpus/<target>/` are made
from the test fixtures (real browser captures, RFC vectors, the built-in
profiles and lists); after changing those or an input format, regenerate
them with

```text
cargo test -p fastdpi-policy --test fuzz_targets -- --ignored write_seed_corpus
cargo test -p fastdpi --test fuzz_targets -- --ignored write_seed_corpus
```

## The live WinDivert test

`crates/fastdpi-windivert/tests/live.rs` runs the real packet path on
loopback: a WinDivert handle diverts a client's real ClientHello, the
planner splits it as the engine would, the parts are re-injected, and a
local TLS server (rustls) must receive exactly the bytes the client sent
and answer them. It needs administrator rights and the WinDivert driver,
so it is ignored by default; CI runs it in the `live-windivert` job on a
hosted Windows runner, which runs elevated. From an elevated shell:

```text
cargo test -p fastdpi-windivert --test live -- --ignored --nocapture
```

The driver files are found the way the engine finds them: the test
executable's folder and its `driver` subfolder, then `<data dir>\driver`
(by default `%ProgramData%\fastdpi\driver`, where `fastdpi driver
install` puts them). Elevated processes ignore `FASTDPI_WINDIVERT_DIR`,
so the test reads it itself and searches the folder it names in place of
`<data dir>\driver`.
An elevated process only loads them from a folder that only administrators
can change, so `target\debug\deps` is skipped. Opening the handle starts
the WinDivert driver service if it is not running; `fastdpi driver unload`
stops it again.

CI gets the files with `.github/scripts/install-windivert.ps1`. It reads
the release URL and the pinned SHA-256 of the zip and of both files from
`crates/fastdpi-windivert/src/driver.rs` and checks them; with
`-Destination` it writes the two files to a folder that it gives to
Administrators. Without `-Destination` it only downloads and checks, which
needs no elevation:

```text
powershell -File .github/scripts/install-windivert.ps1
```

## Releasing

Releases are built and signed on the maintainer's computer, not in CI, and
published with `gh`. The signing key is an Ed25519 key that never enters
the repository and rests encrypted with DPAPI for the maintainer's Windows
account; its public half is in `RELEASE_KEYS`
(`crates/fastdpi/src/release.rs`), and `fastdpi update` installs only
releases signed with a key listed there (see
[Updates](docs/security.md#updates)).

1. Bump `version` in the workspace `Cargo.toml`, update `Cargo.lock`
   (`cargo check`), run the checks above and commit. The release is built
   from that commit: `release.ps1` refuses a working tree with changes,
   and a `v<version>` tag that points at another commit.
2. Build, pack and sign:

   ```text
   powershell -File scripts/release.ps1
   ```

   It builds `fastdpi.exe` (`cargo build --release --locked`), packs it
   with the licenses and the README into
   `dist/fastdpi-<version>-x86_64-pc-windows-msvc.zip`, writes
   `dist/SHA256SUMS`, decrypts the key in memory (default
   `%USERPROFILE%\.fastdpi-release\release-ed25519.pk8.dpapi`;
   `$env:FASTDPI_RELEASE_KEY` or `-Key` names another) and hands it to
   `cargo run --example release-sign -- sign` on its stdin, which writes
   `dist/SHA256SUMS.sig`. It then checks the result the way `fastdpi
   update` checks a download (`release-sign verify dist`) and prints the
   `gh release create` command for the commit it built. `-OutDir` writes
   elsewhere.
3. Push the commit, then run the printed command. The release must not be
   a draft or a pre-release: `fastdpi update` and the installer take
   GitHub's latest release.

A new key: `powershell -File scripts/release.ps1 -NewKey -Key PATH`
writes it encrypted to PATH (in a folder limited to your account) and
prints the public key, which goes into `RELEASE_KEYS` as described under
[Key rotation](docs/security.md#key-rotation). DPAPI ties the key to that
account: keep one offline backup, written once with

```powershell
Add-Type -AssemblyName System.Security
[Text.Encoding]::ASCII.GetString([Security.Cryptography.ProtectedData]::Unprotect(
    [IO.File]::ReadAllBytes('PATH'), $null, 'CurrentUser')) | Set-Content -Encoding ascii E:\fastdpi-release-key.hex
```

on removable media that is kept offline, never on a synced or shared drive.
