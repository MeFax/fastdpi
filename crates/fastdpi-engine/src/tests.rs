//! Tests of the per-packet core (synthetic packets, no WinDivert) and of
//! the control logic (fake backend).
//!
//! Profiles are compiled with the real strategy parser from fastdpi-desync.
//! Tests that need it check [`desync_available`] and skip (with a note on
//! stderr) while that crate is still a stub.

use super::*;
use crate::pipeline::{Action, Core, PluginSetup, WorkerState, deliver_result, outcome_event};
use crate::runtime::{Backend, Session, SessionConfig, Shared};
use fastdpi_config::{AntiCheatMode, DnsMode, ProfileStore, QuicAction, ScopeMode};
use fastdpi_packet::{Packet, TcpFlags, TcpPacketBuilder, UdpPacketBuilder};
use fastdpi_plugin::{PluginHost, PluginLimits};
use fastdpi_policy::{CompiledProfile, LearnedStore, Outcome, OutcomeKind, Policy, PolicyOptions};
use fastdpi_proto::tls::{FakeClientHelloOptions, build_client_hello};
use fastdpi_sys::process::ProcessEntry;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------- helpers

/// True once fastdpi-desync implements its strategy parser (it may still
/// be a stub). Only the parser is probed: once it exists, a planner that
/// misbehaves makes these tests fail instead of skipping them.
fn desync_available() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        std::panic::catch_unwind(|| "split(2)".parse::<fastdpi_desync::Strategy>().is_ok())
            .unwrap_or(false)
    })
}

macro_rules! require_desync {
    () => {
        if !desync_available() {
            eprintln!("skipped: fastdpi-desync is not implemented yet");
            return;
        }
    };
}

/// A unique temporary directory, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir()
            .join("fastdpi-engine-tests")
            .join(format!(
                "{tag}-{}-{}-{nanos}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn paths(&self) -> Paths {
        let p = Paths::with_root(self.path());
        p.ensure().unwrap();
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn no_root() -> Paths {
    Paths::with_root(std::env::temp_dir().join("fastdpi-engine-tests-no-such-root"))
}

const CLIENT: &str = "192.168.1.10:50000";
const SERVER: &str = "203.0.113.7:443";
const TARGET: &str = "blocked.example";

fn sa(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

/// A predictable profile: only `blocked.example` targeted, TLS `split(2)`,
/// no auto-hostlist, no anti-cheat processes.
fn profile() -> Profile {
    let mut p = Profile {
        name: "test".into(),
        ..Profile::default()
    };
    p.targets.lists = vec![];
    p.targets.domains = vec![TARGET.into()];
    p.targets.auto_hostlist = false;
    p.tls.strategy = "split(2)".into();
    p.tls.fallback = vec!["disorder(2)".into()];
    p.anticheat.processes = vec![];
    p
}

fn core_for(p: &Profile) -> Core {
    let cp = CompiledProfile::compile(p, &no_root()).unwrap();
    let policy = Policy::new(
        cp,
        LearnedStore::in_memory(&p.name),
        PolicyOptions::default(),
    );
    Core::new(
        policy,
        dns::DnsRedirector::from_config(&p.dns),
        PluginSetup::default(),
        None,
        256,
    )
}

fn worker() -> WorkerState {
    WorkerState::new(42)
}

fn hello_payload(sni: &str) -> Vec<u8> {
    build_client_hello(&FakeClientHelloOptions {
        sni: sni.into(),
        seed: 7,
        pad_to: Some(517),
    })
}

fn client_hello(sni: &str, seq: u32) -> Packet {
    client_hello_from(CLIENT, SERVER, sni, seq)
}

fn client_hello_from(src: &str, dst: &str, sni: &str, seq: u32) -> Packet {
    TcpPacketBuilder::new(sa(src), sa(dst))
        .seq(seq)
        .ack(1)
        .payload(hello_payload(sni))
        .build()
}

fn server_hello() -> Packet {
    let mut payload = vec![
        0x16, 0x03, 0x03, 0x00, 0x2a, 0x02, 0x00, 0x00, 0x26, 0x03, 0x03,
    ];
    payload.resize(5 + 0x2a, 0);
    TcpPacketBuilder::new(sa(SERVER), sa(CLIENT))
        .seq(9000)
        .ack(2)
        .payload(payload)
        .build()
}

fn sent(action: Action) -> Vec<Packet> {
    match action {
        Action::Send(p) => p,
        other => panic!("expected Send, got {other:?}"),
    }
}

/// Concatenates the payloads of the real (non-fake) TCP segments in
/// sequence order, relative to `base_seq`.
fn reassemble(packets: &[Packet], base_seq: u32, len: usize, ttl: u8) -> Vec<u8> {
    let mut out = vec![None; len];
    for p in packets {
        let Some(tcp) = p.tcp() else { continue };
        if p.info().ttl != ttl || !p.verify_checksums() {
            continue;
        }
        let rel = tcp.seq.wrapping_sub(base_seq) as usize;
        for (i, b) in p.payload().iter().enumerate() {
            if let Some(slot) = out.get_mut(rel + i) {
                *slot = Some(*b);
            }
        }
    }
    out.into_iter().map(|b| b.unwrap_or(0xEE)).collect()
}

fn stats(core: &Core) -> Stats {
    core.counters.snapshot(&core.policy.stats())
}

fn events(rx: &crossbeam_channel::Receiver<EngineEvent>) -> Vec<EngineEvent> {
    rx.try_iter().collect()
}

// ------------------------------------------------------ per-packet core

#[test]
fn targeted_tls_is_desynced() {
    require_desync!();
    let core = core_for(&profile());
    let rx = core.events.subscribe();
    let mut w = worker();
    let hello = client_hello(TARGET, 1000);
    let packets = sent(core.handle(&mut w, hello.as_bytes(), true, Instant::now()));
    assert!(packets.len() >= 2, "split(2) yields two segments");
    for p in &packets {
        assert!(p.verify_checksums());
        assert_eq!(p.src(), hello.src());
        assert_eq!(p.dst(), hello.dst());
    }
    // The real segments carry exactly the original stream.
    assert_eq!(
        reassemble(&packets, 1000, hello.payload().len(), 64),
        hello.payload()
    );
    let first = packets.first().unwrap();
    assert_eq!(first.payload().len(), 2);

    let s = stats(&core);
    assert_eq!((s.diverted, s.tls, s.desynced, s.passed), (1, 1, 1, 0));
    assert_eq!(s.injected, packets.len() as u64);
    assert_eq!(s.fakes, 0);
    assert_eq!(s.tracked_flows, 1, "auto mode tracks the flow");

    let ev = events(&rx);
    let desync = ev
        .iter()
        .find(|e| e.kind == EventKind::Desync)
        .expect("desync event");
    assert_eq!(desync.host.as_deref(), Some(TARGET));
    assert_eq!(desync.protocol.as_deref(), Some("tls"));
    assert_eq!(desync.strategy.as_deref(), Some("split(2)"));
    assert_eq!(desync.level, Some(0));
}

#[test]
fn targeted_tls_over_ipv6() {
    require_desync!();
    let core = core_for(&profile());
    let hello = client_hello_from("[2001:db8::10]:50000", "[2001:db8::7]:443", TARGET, 5);
    let packets = sent(core.handle(&mut worker(), hello.as_bytes(), true, Instant::now()));
    assert!(packets.len() >= 2);
    assert!(packets.iter().all(Packet::verify_checksums));
}

#[test]
fn fakes_are_counted() {
    require_desync!();
    let mut p = profile();
    p.tls.strategy = "fake(ttl=3) split(2)".into();
    let core = core_for(&p);
    let hello = client_hello(TARGET, 1000);
    let packets = sent(core.handle(&mut worker(), hello.as_bytes(), true, Instant::now()));
    let s = stats(&core);
    assert!(s.fakes >= 1, "one fake at least: {s:?}");
    assert!(s.fakes < packets.len() as u64);
    assert_eq!(
        reassemble(&packets, 1000, hello.payload().len(), 64),
        hello.payload()
    );
}

#[test]
fn untargeted_and_unknown_are_reinjected() {
    require_desync!();
    let core = core_for(&profile());
    let mut w = worker();
    let now = Instant::now();
    let other = client_hello("other.example", 1);
    assert_eq!(
        core.handle(&mut w, other.as_bytes(), true, now),
        Action::Reinject
    );
    // Not a ClientHello at all.
    let junk = TcpPacketBuilder::new(sa(CLIENT), sa(SERVER))
        .payload(b"hello world".to_vec())
        .build();
    assert_eq!(
        core.handle(&mut w, junk.as_bytes(), true, now),
        Action::Reinject
    );
    // Inbound TLS is never touched.
    let inbound = client_hello(TARGET, 1);
    assert_eq!(
        core.handle(&mut w, inbound.as_bytes(), false, now),
        Action::Reinject
    );
    // Not even IP.
    assert_eq!(
        core.handle(&mut w, &[0x00, 0x01, 0x02], true, now),
        Action::Reinject
    );
    assert_eq!(core.handle(&mut w, &[], true, now), Action::Reinject);
    let s = stats(&core);
    assert_eq!((s.diverted, s.passed, s.desynced, s.panics), (5, 5, 0, 0));
    assert_eq!(s.tls, 1, "inbound packets are not classified");
}

#[test]
fn rule_disabled_and_wrong_port_pass() {
    require_desync!();
    let mut p = profile();
    p.tls.enabled = false;
    let core = core_for(&p);
    let hello = client_hello(TARGET, 1);
    assert_eq!(
        core.handle(&mut worker(), hello.as_bytes(), true, Instant::now()),
        Action::Reinject
    );
    let core = core_for(&profile());
    let other_port = client_hello_from(CLIENT, "203.0.113.7:8443", TARGET, 1);
    assert_eq!(
        core.handle(&mut worker(), other_port.as_bytes(), true, Instant::now()),
        Action::Reinject
    );
}

#[test]
fn malformed_input_never_panics() {
    require_desync!();
    let core = core_for(&profile());
    let mut w = worker();
    let now = Instant::now();
    let hello = client_hello(TARGET, 1);
    let bytes = hello.as_bytes();
    // Every truncation, plus deterministic byte flips.
    for len in 0..bytes.len() {
        let _ = core.handle(&mut w, &bytes[..len], true, now);
    }
    let mut rng = fastdpi_packet::SplitMix64::new(3);
    for _ in 0..300 {
        let mut copy = bytes.to_vec();
        for _ in 0..4 {
            let r = rng.next_u64() as usize;
            if let Some(b) = copy.get_mut(r % bytes.len()) {
                *b ^= (r >> 32) as u8 | 1;
            }
        }
        let _ = core.handle(&mut w, &copy, true, now);
        let _ = core.handle(&mut w, &copy, false, now);
        let _ = core.feedback(&copy, now);
    }
    assert_eq!(stats(&core).panics, 0);
}

#[test]
fn quic_block_drops() {
    require_desync!();
    let core = core_for(&profile());
    let rx = core.events.subscribe();
    let initial = fastdpi_proto::quic::build_decoy_initial(TARGET, 9, 1250);
    let pkt = UdpPacketBuilder::new(sa("192.168.1.10:61000"), sa(SERVER))
        .payload(initial.clone())
        .build();
    assert_eq!(
        core.handle(&mut worker(), pkt.as_bytes(), true, Instant::now()),
        Action::Drop
    );
    let s = stats(&core);
    assert_eq!((s.quic, s.dropped), (1, 1));
    let drop_ev = events(&rx)
        .into_iter()
        .find(|e| e.kind == EventKind::Drop)
        .expect("drop event");
    assert_eq!(drop_ev.host.as_deref(), Some(TARGET));
    assert_eq!(drop_ev.protocol.as_deref(), Some("quic"));

    // Another host's Initial passes; so does everything with action=pass.
    let other = UdpPacketBuilder::new(sa("192.168.1.10:61001"), sa(SERVER))
        .payload(fastdpi_proto::quic::build_decoy_initial(
            "other.example",
            9,
            1250,
        ))
        .build();
    assert_eq!(
        core.handle(&mut worker(), other.as_bytes(), true, Instant::now()),
        Action::Reinject
    );
    let mut p = profile();
    p.quic.action = QuicAction::Pass;
    let core = core_for(&p);
    assert_eq!(
        core.handle(&mut worker(), pkt.as_bytes(), true, Instant::now()),
        Action::Reinject
    );
}

fn dns_profile(only_targets: bool) -> Profile {
    let mut p = profile();
    p.dns.mode = DnsMode::Redirect;
    p.dns.only_targets = only_targets;
    p.dns.upstream = sa("77.88.8.8:1253");
    p
}

fn dns_query(src: &str, dst: &str, txid: u16, name: &str) -> Packet {
    UdpPacketBuilder::new(sa(src), sa(dst))
        .payload(fastdpi_proto::dns::build_query(txid, name, 1))
        .build()
}

fn dns_reply(src: &str, dst: &str, txid: u16, name: &str) -> Packet {
    let mut msg = fastdpi_proto::dns::build_query(txid, name, 1);
    msg[2] |= 0x80;
    UdpPacketBuilder::new(sa(src), sa(dst)).payload(msg).build()
}

#[test]
fn dns_redirect_round_trip() {
    require_desync!();
    let core = core_for(&dns_profile(true));
    let rx = core.events.subscribe();
    let mut w = worker();
    let now = Instant::now();

    let q = dns_query("192.168.1.10:53000", "192.168.1.1:53", 0xBEEF, TARGET);
    let out = sent(core.handle(&mut w, q.as_bytes(), true, now));
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].dst(), sa("77.88.8.8:1253"));
    assert!(out[0].verify_checksums());

    // Untargeted names keep the system resolver (only-targets).
    let other = dns_query("192.168.1.10:53001", "192.168.1.1:53", 1, "other.example");
    assert_eq!(
        core.handle(&mut w, other.as_bytes(), true, now),
        Action::Reinject
    );

    // The reply is restored to come from the original server.
    let reply = dns_reply("77.88.8.8:1253", "192.168.1.10:53000", 0xBEEF, TARGET);
    let back = sent(core.handle(&mut w, reply.as_bytes(), false, now));
    assert_eq!(back[0].src(), sa("192.168.1.1:53"));
    assert_eq!(back[0].dst(), sa("192.168.1.10:53000"));
    assert!(back[0].verify_checksums());
    // An unknown reply from the upstream passes unchanged.
    assert_eq!(
        core.handle(&mut w, reply.as_bytes(), false, now),
        Action::Reinject
    );

    let s = stats(&core);
    assert_eq!(s.dns_redirected, 1);
    assert_eq!(s.injected, 2);
    let ev = events(&rx);
    let redirect = ev
        .iter()
        .find(|e| e.kind == EventKind::DnsRedirect)
        .unwrap();
    assert_eq!(redirect.host.as_deref(), Some(TARGET));
    assert!(redirect.detail.contains("77.88.8.8:1253"));

    // Without only-targets every query goes to the upstream.
    let core = core_for(&dns_profile(false));
    assert!(matches!(
        core.handle(&mut worker(), other.as_bytes(), true, now),
        Action::Send(_)
    ));
}

#[test]
fn dns_without_redirect_passes() {
    require_desync!();
    let core = core_for(&profile());
    let q = dns_query("192.168.1.10:53000", "192.168.1.1:53", 1, TARGET);
    assert_eq!(
        core.handle(&mut worker(), q.as_bytes(), true, Instant::now()),
        Action::Reinject
    );
    assert_eq!(stats(&core).dns_redirected, 0);
}

const PLUGIN: &str = r#"
return {
  name = "override",
  on_connection = function(ev)
    if ev.host == "plugin.example" then return { strategy = "split(1)" } end
    if ev.host == "drop.example" then return "drop" end
    if ev.host == "bad.example" then return { strategy = "definitely not a strategy((" } end
    if ev.host == "err.example" then error("boom") end
    if ev.host == "check.example" then
      if ev.protocol == "tls" and ev.remote_port == 443 and ev.local_port == 50000
         and ev.remote_ip == "203.0.113.7" and ev.strategy == nil and ev.payload_len > 100 then
        return "drop"
      end
      return "pass"
    end
    if ev.host == "blocked.example" then
      if ev.strategy == "split(2)" and ev.level == 0 then return "pass" end
      return "drop"
    end
    return nil
  end,
}
"#;

fn plugin_worker(core: &Core) -> WorkerState {
    let mut host = PluginHost::new(PluginLimits::default());
    host.load_source("override.lua", PLUGIN, None).unwrap();
    WorkerState::with_plugins(1, host, core.plugins.load().generation)
}

#[test]
fn plugin_overrides_decisions() {
    require_desync!();
    let core = core_for(&profile());
    let rx = core.events.subscribe();
    let mut w = plugin_worker(&core);
    let now = Instant::now();
    let run =
        |w: &mut WorkerState, sni: &str| core.handle(w, client_hello(sni, 1).as_bytes(), true, now);

    // Untargeted host desynced with the plugin's strategy.
    let packets = sent(run(&mut w, "plugin.example"));
    assert!(packets.len() >= 2);
    assert_eq!(packets[0].payload().len(), 1);
    let ev = events(&rx);
    let d = ev.iter().find(|e| e.kind == EventKind::Desync).unwrap();
    assert_eq!(d.strategy.as_deref(), Some("split(1)"));
    assert_eq!(d.host.as_deref(), Some("plugin.example"));

    assert_eq!(run(&mut w, "drop.example"), Action::Drop);
    // The event fields reach the plugin.
    assert_eq!(run(&mut w, "check.example"), Action::Drop);
    // The policy's strategy is offered (and the plugin keeps the packet).
    assert_eq!(run(&mut w, TARGET), Action::Reinject);

    // Invalid strategy: plugin-error event, policy decision stands.
    assert_eq!(run(&mut w, "bad.example"), Action::Reinject);
    let ev = events(&rx);
    assert!(ev.iter().any(|e| e.kind == EventKind::PluginError
        && e.strategy.as_deref() == Some("definitely not a strategy((")));
    // Cached: still the default decision, no panic.
    assert_eq!(run(&mut w, "bad.example"), Action::Reinject);

    // A failing hook yields the default decision.
    for _ in 0..8 {
        assert_eq!(run(&mut w, "err.example"), Action::Reinject);
    }
    assert_eq!(stats(&core).panics, 0);
}

#[test]
fn plugins_cannot_cross_scope_or_exclude() {
    require_desync!();
    let mut p = profile();
    p.targets.exclude = vec!["plugin.example".into()];
    let core = core_for(&p);
    let mut w = plugin_worker(&core);
    let hello = client_hello("plugin.example", 1);
    assert_eq!(
        core.handle(&mut w, hello.as_bytes(), true, Instant::now()),
        Action::Reinject
    );

    let mut p = profile();
    p.scope.mode = ScopeMode::Apps;
    p.scope.apps = vec!["no-such-app.exe".into()];
    let core = core_for(&p);
    let mut w = plugin_worker(&core);
    assert_eq!(
        core.handle(&mut w, hello.as_bytes(), true, Instant::now()),
        Action::Reinject
    );
}

#[test]
fn panics_are_contained() {
    require_desync!();
    let core = core_for(&profile());
    let rx = core.events.subscribe();
    let mut w = plugin_worker(&core);
    core.inject_panic.store(true, Ordering::Relaxed);
    let action = core.handle(
        &mut w,
        client_hello(TARGET, 1).as_bytes(),
        true,
        Instant::now(),
    );
    assert_eq!(action, Action::Reinject);
    assert_eq!(stats(&core).panics, 1);
    assert!(events(&rx).iter().any(|e| e.kind == EventKind::Error));

    // The worker recovers (its plugin host is rebuilt from the setup).
    core.inject_panic.store(false, Ordering::Relaxed);
    assert!(matches!(
        core.handle(
            &mut w,
            client_hello(TARGET, 1).as_bytes(),
            true,
            Instant::now()
        ),
        Action::Send(_)
    ));
}

#[test]
fn feedback_drives_auto_mode() {
    require_desync!();
    let mut p = profile();
    p.auto.fail_threshold = 1;
    let core = core_for(&p);
    let rx = core.events.subscribe();
    let mut w = worker();
    let now = Instant::now();

    // SYN-ACK TTL → hop estimate.
    let synack = TcpPacketBuilder::new(sa(SERVER), sa(CLIENT))
        .flags(TcpFlags(TcpFlags::SYN | TcpFlags::ACK))
        .ttl(120)
        .build();
    assert!(core.feedback(synack.as_bytes(), now).is_empty());
    assert_eq!(core.policy.hops(sa(SERVER).ip()), Some(8));

    // Desync, then the ServerHello → success.
    sent(core.handle(&mut w, client_hello(TARGET, 1).as_bytes(), true, now));
    let outcomes = core.feedback(server_hello().as_bytes(), now);
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].kind, OutcomeKind::Success);
    core.publish_outcomes(outcomes);
    assert!(events(&rx).iter().any(|e| e.kind == EventKind::Success));

    // Another connection reset right after the hello → failure + escalation.
    let port = "192.168.1.10:50001";
    sent(core.handle(
        &mut w,
        client_hello_from(port, SERVER, TARGET, 1).as_bytes(),
        true,
        now,
    ));
    let rst = TcpPacketBuilder::new(sa(SERVER), sa(port))
        .flags(TcpFlags(TcpFlags::RST))
        .build();
    let outcomes = core.feedback(rst.as_bytes(), now);
    assert!(
        outcomes
            .iter()
            .any(|o| matches!(o.kind, OutcomeKind::Failure { .. }))
    );
    assert!(
        outcomes
            .iter()
            .any(|o| o.kind == OutcomeKind::Escalated { from: 0, to: 1 })
    );
    core.publish_outcomes(outcomes);
    let ev = events(&rx);
    assert!(
        ev.iter()
            .any(|e| e.kind == EventKind::Failure && e.detail == "reset")
    );
    assert!(ev.iter().any(|e| e.kind == EventKind::Escalated));
    let s = stats(&core);
    assert_eq!((s.successes, s.failures, s.escalations), (1, 1, 1));

    // Level 1 now: the fallback strategy is used.
    let packets = sent(core.handle(
        &mut w,
        client_hello_from("192.168.1.10:50002", SERVER, TARGET, 1).as_bytes(),
        true,
        now,
    ));
    assert!(packets.len() >= 2);
    assert!(events(&rx).iter().any(|e| e.kind == EventKind::Desync
        && e.level == Some(1)
        && e.strategy.as_deref() == Some("disorder(2)")));
}

#[test]
fn http_response_feedback() {
    require_desync!();
    let core = core_for(&profile());
    let req = TcpPacketBuilder::new(sa("192.168.1.10:50100"), sa("203.0.113.7:80"))
        .seq(1)
        .payload(format!("GET / HTTP/1.1\r\nHost: {TARGET}\r\n\r\n").into_bytes())
        .build();
    assert!(matches!(
        core.handle(&mut worker(), req.as_bytes(), true, Instant::now()),
        Action::Send(_) | Action::Reinject
    ));
    assert_eq!(stats(&core).http, 1);
    let resp = TcpPacketBuilder::new(sa("203.0.113.7:80"), sa("192.168.1.10:50100"))
        .payload(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec())
        .build();
    let outcomes = core.feedback(resp.as_bytes(), Instant::now());
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].kind, OutcomeKind::Success);
}

#[cfg(windows)]
#[test]
fn process_scope_uses_owner_table() {
    require_desync!();
    let exe = std::env::current_exe().unwrap();
    let me = exe.file_name().unwrap().to_string_lossy().into_owned();
    let pid = std::process::id();
    let hello = client_hello(TARGET, 1);
    let now = Instant::now();

    let mut p = profile();
    p.scope.mode = ScopeMode::Apps;
    p.scope.apps = vec!["chrome.exe".into()];
    let core = core_for(&p);
    core.owners.insert(6, 50000, pid, now);
    assert_eq!(
        core.handle(&mut worker(), hello.as_bytes(), true, now),
        Action::Reinject
    );

    p.scope.apps = vec![me.to_uppercase()];
    let core = core_for(&p);
    core.owners.insert(6, 50000, pid, now);
    let rx = core.events.subscribe();
    sent(core.handle(&mut worker(), hello.as_bytes(), true, now));
    let ev = events(&rx);
    let d = ev.iter().find(|e| e.kind == EventKind::Desync).unwrap();
    assert!(
        d.app
            .as_deref()
            .is_some_and(|a| a.eq_ignore_ascii_case(&me))
    );

    // exclude-apps always wins.
    let mut p = profile();
    p.scope.exclude_apps = vec![me];
    let core = core_for(&p);
    core.owners.insert(6, 50000, pid, now);
    assert_eq!(
        core.handle(&mut worker(), hello.as_bytes(), true, now),
        Action::Reinject
    );
}

#[test]
fn strategy_override_desyncs_everything_in_scope() {
    require_desync!();
    let core = core_for(&profile());
    core.policy
        .set_override(Some(runtime::parse_override("split(3)").unwrap()));
    let packets = sent(core.handle(
        &mut worker(),
        client_hello("anything.example", 1).as_bytes(),
        true,
        Instant::now(),
    ));
    assert_eq!(packets[0].payload().len(), 3);
    assert!(matches!(
        runtime::parse_override("((nope"),
        Err(EngineError::Policy(
            fastdpi_policy::PolicyError::Strategy { .. }
        ))
    ));
}

// ------------------------------------------------- pipeline helpers (no desync)

#[test]
fn plugin_setup_from_profile() {
    let tmp = TempDir::new("setup");
    let paths = tmp.paths();
    let profile = fastdpi_config::parse_profile(
        r#"
name = "p"
[plugins]
enabled = ["recorder"]
[plugins.settings.recorder]
level = 3
hosts = ["a.example", "b.example"]
[plugins.settings.recorder.nested]
on = true
"#,
        "test",
    )
    .unwrap();
    std::fs::write(
        paths.plugin_file("recorder"),
        r#"
local seen = 0
return {
  name = "recorder",
  version = "1.2.3",
  on_load = function(settings)
    assert(settings.level == 3)
    assert(settings.hosts[2] == "b.example")
    assert(settings.nested.on == true)
  end,
  on_result = function(ev) seen = seen + 1 end,
}
"#,
    )
    .unwrap();

    let disabled = PluginSetup::new(&profile, &paths, false);
    assert!(!disabled.is_active());
    assert!(disabled.build_host().unwrap().is_none());

    let mut setup = PluginSetup::new(&profile, &paths, true);
    assert!(setup.is_active());
    assert_eq!(setup.settings["recorder"]["hosts"][0], "a.example");
    let host = setup.probe().unwrap().expect("host");
    assert_eq!(setup.loaded, ["recorder"]);
    assert!(setup.wants_results);
    assert!(host.wants_results());
    assert!(setup.same_source(&PluginSetup::new(&profile, &paths, true)));
    assert!(!setup.same_source(&disabled));

    // A missing plugin is a load error.
    let mut missing = profile.clone();
    missing.plugins.enabled = vec!["nope".into()];
    let err = PluginSetup::new(&missing, &paths, true)
        .probe()
        .unwrap_err();
    assert!(err.to_string().contains("nope"));
}

#[test]
fn outcomes_to_events_and_plugins() {
    let outcome = |kind| Outcome {
        host: "h.example".into(),
        app: Some("chrome.exe".into()),
        strategy: Some("split(2)".into()),
        level: Some(1),
        kind,
    };
    let e = outcome_event(&outcome(OutcomeKind::Success));
    assert_eq!(e.kind, EventKind::Success);
    assert_eq!(e.host.as_deref(), Some("h.example"));
    assert_eq!(e.app.as_deref(), Some("chrome.exe"));
    assert_eq!(e.level, Some(1));
    let e = outcome_event(&outcome(OutcomeKind::Failure {
        reason: "timeout".into(),
    }));
    assert_eq!((e.kind, e.detail.as_str()), (EventKind::Failure, "timeout"));
    let e = outcome_event(&outcome(OutcomeKind::Escalated { from: 0, to: 2 }));
    assert_eq!(
        (e.kind, e.detail.as_str()),
        (EventKind::Escalated, "level 0 -> 2")
    );
    assert_eq!(
        outcome_event(&outcome(OutcomeKind::AutoListed)).kind,
        EventKind::AutoListed
    );

    // on_result receives successes and failures; a failing hook is harmless.
    let mut host = PluginHost::new(PluginLimits::default());
    host.load_source(
        "results.lua",
        r#"
local calls = 0
return {
  name = "results",
  on_result = function(ev)
    calls = calls + 1
    assert(ev.host == "h.example")
    if ev.success then assert(ev.reason == "ok") else assert(ev.reason == "reset") end
    if calls > 2 then error("enough") end
  end,
}
"#,
        None,
    )
    .unwrap();
    deliver_result(&mut host, &outcome(OutcomeKind::Success));
    deliver_result(
        &mut host,
        &outcome(OutcomeKind::Failure {
            reason: "reset".into(),
        }),
    );
    deliver_result(&mut host, &outcome(OutcomeKind::AutoListed));
    deliver_result(&mut host, &outcome(OutcomeKind::Success));
    assert!(host.plugins()[0].active);
}

// ------------------------------------------------------ control logic

#[derive(Default)]
struct FakeState {
    opens: AtomicUsize,
    closes: AtomicUsize,
    fail_open: AtomicBool,
    reject_filters: AtomicBool,
    driver_stops: AtomicUsize,
    processes: parking_lot::Mutex<Vec<ProcessEntry>>,
    last: parking_lot::Mutex<Option<SessionConfig>>,
}

struct FakeBackend(Arc<FakeState>);

impl Backend for FakeBackend {
    fn check_filter(
        &self,
        _: &str,
        _: fastdpi_windivert::Layer,
    ) -> Result<(), fastdpi_windivert::Error> {
        if self.0.reject_filters.load(Ordering::SeqCst) {
            return Err(fastdpi_windivert::Error::Filter {
                message: "unexpected token".into(),
                pos: 3,
            });
        }
        Ok(())
    }

    fn open(&self, _: &Arc<Core>, cfg: &SessionConfig) -> Result<Session, EngineError> {
        if self.0.fail_open.load(Ordering::SeqCst) {
            return Err(EngineError::Other("fake open failure".into()));
        }
        self.0.opens.fetch_add(1, Ordering::SeqCst);
        *self.0.last.lock() = Some(cfg.clone());
        let state = Arc::clone(&self.0);
        Ok(Session::fake(
            cfg.workers,
            Box::new(move || {
                state.closes.fetch_add(1, Ordering::SeqCst);
            }),
        ))
    }

    fn library_path(&self) -> Option<String> {
        Some("C:\\fake\\WinDivert.dll".into())
    }

    fn stop_driver(&self) -> std::io::Result<bool> {
        self.0.driver_stops.fetch_add(1, Ordering::SeqCst);
        Ok(true)
    }

    fn processes(&self) -> Vec<ProcessEntry> {
        let mut list = self.0.processes.lock().clone();
        list.push(ProcessEntry {
            pid: 4,
            parent_pid: 0,
            name: "System".into(),
        });
        list
    }
}

fn fake() -> Arc<FakeState> {
    Arc::new(FakeState::default())
}

fn start(tmp: &TempDir, p: Profile, state: &Arc<FakeState>) -> Result<Engine, EngineError> {
    let mut opts = EngineOptions::new(p, tmp.paths());
    opts.event_buffer = 64;
    Engine::start_with(opts, Box::new(FakeBackend(Arc::clone(state))))
}

#[test]
fn start_toggle_and_shutdown() {
    require_desync!();
    let tmp = TempDir::new("toggle");
    let state = fake();
    let engine = start(&tmp, profile(), &state).unwrap();
    let rx = engine.subscribe();
    let st = engine.status();
    assert_eq!(st.state, EngineState::Running);
    assert_eq!(st.profile, "test");
    assert_eq!(st.workers, 2);
    assert_eq!(st.windivert.as_deref(), Some("C:\\fake\\WinDivert.dll"));
    assert!(engine.is_enabled());
    assert_eq!(state.opens.load(Ordering::SeqCst), 1);

    engine.set_enabled(false).unwrap();
    engine.set_enabled(false).unwrap();
    assert_eq!(engine.status().state, EngineState::Disabled);
    assert_eq!(engine.status().workers, 0);
    assert!(!engine.is_enabled());
    assert_eq!(state.closes.load(Ordering::SeqCst), 1);

    engine.set_enabled(true).unwrap();
    assert_eq!(engine.status().state, EngineState::Running);
    assert_eq!(state.opens.load(Ordering::SeqCst), 2);
    let kinds: Vec<_> = events(&rx).into_iter().map(|e| e.kind).collect();
    assert_eq!(kinds, [EventKind::Disabled, EventKind::Enabled]);

    let clone = engine.clone();
    engine.shutdown().unwrap();
    engine.shutdown().unwrap();
    assert_eq!(clone.status().state, EngineState::Stopped);
    assert_eq!(state.closes.load(Ordering::SeqCst), 2);
    assert!(matches!(clone.set_enabled(true), Err(EngineError::Stopped)));
    assert!(matches!(clone.reload(profile()), Err(EngineError::Stopped)));
    assert!(matches!(
        clone.set_strategy_override(Some("split(1)")),
        Err(EngineError::Stopped)
    ));
    // Subscribers are disconnected.
    assert!(rx.recv_timeout(Duration::from_secs(1)).is_err());
    assert!(clone.subscribe().recv().is_err());
}

#[test]
fn start_disabled_and_failures() {
    require_desync!();
    let tmp = TempDir::new("failures");
    let state = fake();
    let mut opts = EngineOptions::new(profile(), tmp.paths());
    opts.enabled = false;
    let engine = Engine::start_with(opts, Box::new(FakeBackend(Arc::clone(&state)))).unwrap();
    assert_eq!(engine.status().state, EngineState::Disabled);
    assert_eq!(state.opens.load(Ordering::SeqCst), 0);

    // Opening fails: Failed state, error event; disabling clears it.
    state.fail_open.store(true, Ordering::SeqCst);
    let rx = engine.subscribe();
    assert!(engine.set_enabled(true).is_err());
    assert!(matches!(engine.status().state, EngineState::Failed { .. }));
    assert!(events(&rx).iter().any(|e| e.kind == EventKind::Error));
    engine.set_enabled(false).unwrap();
    assert_eq!(engine.status().state, EngineState::Disabled);
    // Retrying after the cause is gone works.
    state.fail_open.store(false, Ordering::SeqCst);
    engine.set_enabled(true).unwrap();
    assert_eq!(engine.status().state, EngineState::Running);
    drop(engine);
    assert_eq!(
        state.closes.load(Ordering::SeqCst),
        1,
        "dropping the last handle shuts down"
    );

    // Start itself fails when the handles cannot be opened...
    state.fail_open.store(true, Ordering::SeqCst);
    assert!(start(&tmp, profile(), &state).is_err());
    state.fail_open.store(false, Ordering::SeqCst);
    // ... or a generated filter is rejected (with the filter in the message).
    state.reject_filters.store(true, Ordering::SeqCst);
    let err = start(&tmp, profile(), &state).unwrap_err().to_string();
    assert!(
        err.contains("divert filter") && err.contains("!impostor"),
        "{err}"
    );
    state.reject_filters.store(false, Ordering::SeqCst);
    // ... or a plugin is missing.
    let mut p = profile();
    p.plugins.enabled = vec!["missing".into()];
    assert!(matches!(
        start(&tmp, p, &state),
        Err(EngineError::Plugin(_))
    ));
    // ... or the strategy override is invalid.
    let mut opts = EngineOptions::new(profile(), tmp.paths());
    opts.strategy_override = Some("bogus((".into());
    assert!(matches!(
        Engine::start_with(opts, Box::new(FakeBackend(Arc::clone(&state)))),
        Err(EngineError::Policy(_))
    ));
}

#[test]
fn reload_reopens_only_when_needed() {
    require_desync!();
    let tmp = TempDir::new("reload");
    let state = fake();
    let engine = start(&tmp, profile(), &state).unwrap();
    let rx = engine.subscribe();

    // Strategy change only: same filters, same handles.
    let mut p = profile();
    p.name = "second".into();
    p.tls.strategy = "disorder(1)".into();
    engine.reload(p.clone()).unwrap();
    assert_eq!(state.opens.load(Ordering::SeqCst), 1);
    assert_eq!(engine.status().profile, "second");
    let ev = events(&rx);
    assert!(
        ev.iter()
            .any(|e| e.kind == EventKind::Reloaded && !e.detail.contains("re-opened"))
    );

    // Filter change (QUIC no longer intercepted): new handles first.
    p.quic.action = QuicAction::Pass;
    engine.reload(p.clone()).unwrap();
    assert_eq!(state.opens.load(Ordering::SeqCst), 2);
    assert_eq!(state.closes.load(Ordering::SeqCst), 1);
    let cfg = state.last.lock().clone().unwrap();
    assert!(!cfg.filters.divert.contains("udp.Payload[0] >= 0xC0"));
    assert!(
        events(&rx)
            .iter()
            .any(|e| e.kind == EventKind::Reloaded && e.detail.contains("re-opened"))
    );

    // Worker count change also re-opens.
    p.advanced.workers = 4;
    engine.reload(p.clone()).unwrap();
    assert_eq!(engine.status().workers, 4);

    // Invalid profile: error, previous profile stays.
    let mut bad = p.clone();
    bad.name = "bad".into();
    bad.tls.strategy = "not-a-strategy((".into();
    assert!(engine.reload(bad).is_err());
    assert_eq!(engine.status().profile, "second");

    // Opening the new handles fails: old ones stay, profile unchanged.
    state.fail_open.store(true, Ordering::SeqCst);
    let mut p3 = p.clone();
    p3.name = "third".into();
    p3.advanced.workers = 1;
    assert!(engine.reload(p3).is_err());
    assert_eq!(engine.status().profile, "second");
    assert_eq!(engine.status().state, EngineState::Running);
    state.fail_open.store(false, Ordering::SeqCst);

    // While disabled a reload changes the profile without opening anything.
    engine.set_enabled(false).unwrap();
    let opens = state.opens.load(Ordering::SeqCst);
    let mut p4 = p.clone();
    p4.name = "fourth".into();
    p4.advanced.workers = 3;
    engine.reload(p4).unwrap();
    assert_eq!(state.opens.load(Ordering::SeqCst), opens);
    engine.set_enabled(true).unwrap();
    assert_eq!(engine.status().workers, 3);

    // DNS redirect switched on by a reload.
    assert!(engine.inner.shared.core.dns.load().is_none());
    let mut p5 = dns_profile(true);
    p5.name = "fifth".into();
    engine.reload(p5).unwrap();
    assert!(engine.inner.shared.core.dns.load().is_some());
    engine.shutdown().unwrap();
}

#[test]
fn reload_retries_failed_open() {
    require_desync!();
    let tmp = TempDir::new("reload-retry");
    let state = fake();
    let engine = start(&tmp, profile(), &state).unwrap();
    engine.set_enabled(false).unwrap();
    state.fail_open.store(true, Ordering::SeqCst);
    assert!(engine.set_enabled(true).is_err());
    assert!(matches!(engine.status().state, EngineState::Failed { .. }));

    // Still failing: the reload applies the profile but reports the error.
    let mut p = profile();
    p.name = "fixed".into();
    assert!(engine.reload(p.clone()).is_err());
    assert_eq!(engine.status().profile, "fixed");
    assert!(matches!(engine.status().state, EngineState::Failed { .. }));

    // Cause gone: the next reload opens the handles.
    state.fail_open.store(false, Ordering::SeqCst);
    engine.reload(p).unwrap();
    assert_eq!(engine.status().state, EngineState::Running);
    engine.shutdown().unwrap();
}

#[test]
fn tuner_mode() {
    require_desync!();
    let tmp = TempDir::new("tuner");
    let state = fake();
    let mut p = profile();
    p.anticheat.processes = vec!["EasyAntiCheat.exe".into()];
    state.processes.lock().push(ProcessEntry {
        pid: 77,
        parent_pid: 1,
        name: "EasyAntiCheat.exe".into(),
    });
    let mut opts = EngineOptions::new(p, tmp.paths());
    opts.pid_scope = Some(12345);
    opts.strategy_override = Some("split(1)".into());
    let engine = Engine::start_with(opts, Box::new(FakeBackend(Arc::clone(&state)))).unwrap();
    // No anti-cheat guard in tuner mode, and the socket layer is tracked.
    assert_eq!(engine.status().state, EngineState::Running);
    let cfg = state.last.lock().clone().unwrap();
    assert!(cfg.filters.socket.is_some());
    engine.set_strategy_override(Some("disorder(1)")).unwrap();
    engine.set_strategy_override(None).unwrap();
    assert!(engine.set_strategy_override(Some("((")).is_err());
    engine.shutdown().unwrap();
    // Nothing is persisted in tuner mode.
    assert!(!tmp.paths().learned_file().exists());
}

/// A `Shared` driven manually (no background threads).
fn shared_for(tmp: &TempDir, p: &Profile, state: &Arc<FakeState>, enabled: bool) -> Arc<Shared> {
    let paths = tmp.paths();
    let cp = CompiledProfile::compile(p, &paths).unwrap();
    let config = SessionConfig::new(&cp, None);
    let policy = Policy::new(
        cp,
        LearnedStore::in_memory(&p.name),
        PolicyOptions::default(),
    );
    let core = Arc::new(Core::new(policy, None, PluginSetup::default(), None, 64));
    Arc::new(Shared::new(
        core,
        Box::new(FakeBackend(Arc::clone(state))),
        paths,
        false,
        false,
        config,
        enabled,
    ))
}

fn anticheat_profile(delay: u64) -> Profile {
    let mut p = profile();
    p.anticheat.mode = AntiCheatMode::Pause;
    p.anticheat.processes = vec!["EasyAntiCheat*".into(), "vgc".into()];
    p.anticheat.resume_delay = delay;
    p.anticheat.unload_driver = true;
    p
}

fn set_running(state: &FakeState, names: &[&str]) {
    *state.processes.lock() = names
        .iter()
        .map(|n| ProcessEntry {
            pid: 100,
            parent_pid: 1,
            name: (*n).to_owned(),
        })
        .collect();
}

#[test]
fn anticheat_pause_and_resume() {
    require_desync!();
    let tmp = TempDir::new("anticheat");
    let state = fake();
    let shared = shared_for(&tmp, &anticheat_profile(0), &state, true);
    let rx = shared.core.events.subscribe();
    let (mut guard, mut matcher) = (GuardState::default(), ProcessMatcher::default());
    shared.open_initial().unwrap();
    assert_eq!(shared.status().state, EngineState::Running);

    // A trigger appears: handles closed, driver unloaded.
    set_running(&state, &["explorer.exe", "EasyAntiCheat_EOS.exe"]);
    shared.guard_step(&mut guard, &mut matcher);
    match shared.status().state {
        EngineState::Paused { reason } => assert!(reason.contains("EasyAntiCheat_EOS.exe")),
        other => panic!("expected paused, got {other:?}"),
    }
    assert_eq!(state.closes.load(Ordering::SeqCst), 1);
    assert_eq!(state.driver_stops.load(Ordering::SeqCst), 1);
    // Enabling while paused stays paused.
    shared.set_enabled(true).unwrap();
    assert!(matches!(shared.status().state, EngineState::Paused { .. }));
    assert_eq!(state.opens.load(Ordering::SeqCst), 1);

    // Still running: nothing changes.
    shared.guard_step(&mut guard, &mut matcher);
    assert_eq!(state.driver_stops.load(Ordering::SeqCst), 1);

    // Gone (resume-delay 0): reopened.
    set_running(&state, &["explorer.exe"]);
    shared.guard_step(&mut guard, &mut matcher);
    assert_eq!(shared.status().state, EngineState::Running);
    assert_eq!(state.opens.load(Ordering::SeqCst), 2);
    let kinds: Vec<_> = events(&rx).into_iter().map(|e| e.kind).collect();
    assert!(kinds.contains(&EventKind::Paused) && kinds.contains(&EventKind::Resumed));

    // Disabled by the user during a pause: the resume does not reopen.
    set_running(&state, &["VGC.exe"]);
    shared.guard_step(&mut guard, &mut matcher);
    shared.set_enabled(false).unwrap();
    assert_eq!(shared.status().state, EngineState::Disabled);
    set_running(&state, &[]);
    shared.guard_step(&mut guard, &mut matcher);
    assert_eq!(shared.status().state, EngineState::Disabled);
    assert_eq!(state.opens.load(Ordering::SeqCst), 2);
    shared.shutdown().unwrap();
}

#[test]
fn anticheat_respects_resume_delay_and_mode() {
    require_desync!();
    let tmp = TempDir::new("anticheat-delay");
    let state = fake();
    let shared = shared_for(&tmp, &anticheat_profile(3600), &state, true);
    let (mut guard, mut matcher) = (GuardState::default(), ProcessMatcher::default());
    // Already running before the first open: never opened at all.
    set_running(&state, &["EasyAntiCheat.exe"]);
    shared.guard_step(&mut guard, &mut matcher);
    shared.open_initial().unwrap();
    assert!(matches!(shared.status().state, EngineState::Paused { .. }));
    assert_eq!(state.opens.load(Ordering::SeqCst), 0);
    set_running(&state, &[]);
    shared.guard_step(&mut guard, &mut matcher);
    assert!(
        matches!(shared.status().state, EngineState::Paused { .. }),
        "resume-delay not elapsed"
    );

    // Switching the guard off (reload) resumes right away.
    let mut p = anticheat_profile(3600);
    p.anticheat.mode = AntiCheatMode::Off;
    shared.reload(p).unwrap();
    shared.guard_step(&mut guard, &mut matcher);
    assert_eq!(shared.status().state, EngineState::Running);
    assert_eq!(state.opens.load(Ordering::SeqCst), 1);
    shared.shutdown().unwrap();
}

#[test]
fn unload_driver_disables() {
    require_desync!();
    let tmp = TempDir::new("unload");
    let state = fake();
    let engine = start(&tmp, profile(), &state).unwrap();
    assert!(engine.unload_driver().unwrap());
    assert_eq!(engine.status().state, EngineState::Disabled);
    assert_eq!(state.driver_stops.load(Ordering::SeqCst), 1);
    engine.shutdown().unwrap();
}

#[test]
fn learned_state_persists_and_forget() {
    require_desync!();
    let tmp = TempDir::new("learned");
    let state = fake();
    let mut p = profile();
    p.auto.fail_threshold = 1;
    let engine = start(&tmp, p, &state).unwrap();
    let core = &engine.inner.shared.core;
    let now = Instant::now();
    sent(core.handle(&mut worker(), client_hello(TARGET, 1).as_bytes(), true, now));
    let rst = TcpPacketBuilder::new(sa(SERVER), sa(CLIENT))
        .flags(TcpFlags(TcpFlags::RST))
        .build();
    core.publish_outcomes(core.feedback(rst.as_bytes(), now));
    let learned = engine.learned();
    assert_eq!(learned.len(), 1);
    assert_eq!(learned[0].host, TARGET);
    assert_eq!(learned[0].level, 1);
    engine.shutdown().unwrap();
    assert!(tmp.paths().learned_file().exists(), "saved on shutdown");

    // Restart: the level is remembered; forget removes it.
    let engine = start(
        &tmp,
        {
            let mut p = profile();
            p.auto.fail_threshold = 1;
            p
        },
        &state,
    )
    .unwrap();
    assert_eq!(engine.learned().len(), 1);
    assert_eq!(engine.forget(Some("https://Blocked.Example/x")), 1);
    assert!(engine.learned().is_empty());
    engine.shutdown().unwrap();
}

#[test]
fn status_serializes() {
    let status = EngineStatus {
        state: EngineState::Paused { reason: "x".into() },
        profile: "default".into(),
        uptime_secs: 3,
        stats: Stats::default(),
        windivert: None,
        plugins: vec![],
        workers: 0,
    };
    let json = serde_json::to_value(&status).unwrap();
    assert_eq!(json["state"], "paused");
    assert_eq!(json["reason"], "x");
    let back: EngineStatus = serde_json::from_value(json).unwrap();
    assert_eq!(back, status);
    let ev = EngineEvent::new(EventKind::DnsRedirect, "d");
    let json = serde_json::to_value(&ev).unwrap();
    assert_eq!(json["kind"], "dns-redirect");
}

#[test]
fn start_requires_elevation() {
    if fastdpi_sys::admin::is_elevated() {
        eprintln!("skipped: running elevated");
        return;
    }
    let tmp = TempDir::new("elevation");
    let err = Engine::start(EngineOptions::new(profile(), tmp.paths())).unwrap_err();
    assert!(matches!(err, EngineError::NotElevated));
}

// ------------------------------------------------------ real WinDivert

/// Directory holding WinDivert.dll + WinDivert64.sys, if any.
fn windivert_dir() -> Option<PathBuf> {
    let candidates = [
        std::env::var_os("FASTDPI_WINDIVERT_DIR").map(PathBuf::from),
        Some(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../target-fastdpi-windivert/wd/WinDivert-2.2.2-A/x64"),
        ),
    ];
    candidates
        .into_iter()
        .flatten()
        .find(|d| d.join("WinDivert.dll").is_file())
}

#[test]
fn builtin_profile_filters_compile_in_windivert() {
    require_desync!();
    let Some(dir) = windivert_dir() else {
        eprintln!("skipped: WinDivert.dll not available");
        return;
    };
    let wd = match fastdpi_windivert::WinDivert::load_from(&dir) {
        Ok(wd) => wd,
        Err(e) => {
            eprintln!("skipped: WinDivert.dll could not be loaded: {e}");
            return;
        }
    };
    let backend = runtime::WinDivertBackend::new(wd);
    let store = ProfileStore::new(no_root());
    for name in fastdpi_config::builtin::names() {
        let profile = store.load(name).unwrap();
        let cp = CompiledProfile::compile(&profile, &no_root()).unwrap();
        for pid_scope in [None, Some(1)] {
            let cfg = SessionConfig::new(&cp, pid_scope);
            runtime::validate_filters(&backend, &cfg.filters)
                .unwrap_or_else(|e| panic!("profile {name}: {e}"));
        }
    }
}

#[test]
#[ignore = "needs Administrator rights and an installed WinDivert driver"]
fn real_engine_start_and_toggle() {
    let tmp = TempDir::new("real");
    let mut opts = EngineOptions::new(profile(), tmp.paths());
    opts.plugins = false;
    if let Some(dir) = windivert_dir() {
        // Safety: test-only, set before any thread reads it.
        unsafe { std::env::set_var("FASTDPI_WINDIVERT_DIR", dir) };
    }
    let engine = Engine::start(opts).expect("engine starts");
    assert_eq!(engine.status().state, EngineState::Running);
    std::thread::sleep(Duration::from_millis(500));
    engine.set_enabled(false).unwrap();
    assert_eq!(engine.status().state, EngineState::Disabled);
    engine.set_enabled(true).unwrap();
    assert_eq!(engine.status().state, EngineState::Running);
    let mut p = profile();
    p.quic.action = QuicAction::Pass;
    engine.reload(p).unwrap();
    engine.shutdown().unwrap();
    assert_eq!(engine.status().state, EngineState::Stopped);
}
