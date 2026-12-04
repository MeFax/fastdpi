//! Live-network tests. They need unfiltered internet access and are ignored
//! by default: `cargo test -p fastdpi-check --test live -- --ignored`.

use fastdpi_check::dns::{resolve_doh, resolve_system, resolve_udp};
use fastdpi_check::probe::{probe_http, probe_tls};
use fastdpi_check::tune::{BypassController, TuneOptions, TuneProtocol, tune};
use fastdpi_check::{Blocking, CheckOptions, ProbeOutcome, Resolution, check_domain, check_many};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

const T: Duration = Duration::from_secs(8);

fn first_v4(r: &Resolution) -> IpAddr {
    *r.addrs()
        .iter()
        .find(|a| a.is_ipv4())
        .unwrap_or_else(|| panic!("no IPv4 in {r:?}"))
}

#[test]
#[ignore = "needs internet access"]
fn doh_resolves_example_com() {
    let r = resolve_doh("example.com", T);
    assert!(!r.addrs().is_empty(), "{r:?}");
}

#[test]
#[ignore = "needs internet access"]
fn doh_reports_nxdomain() {
    assert_eq!(
        resolve_doh("does-not-exist-7f3a9c.example", T),
        Resolution::NxDomain
    );
}

#[test]
#[ignore = "needs internet access"]
fn system_resolves_example_com() {
    let r = resolve_system("example.com", T);
    assert!(!r.addrs().is_empty(), "{r:?}");
}

#[test]
#[ignore = "needs internet access (UDP/53 to 1.1.1.1)"]
fn udp_resolves_example_com() {
    let r = resolve_udp("example.com", "1.1.1.1:53".parse().unwrap(), T);
    assert!(!r.addrs().is_empty(), "{r:?}");
}

#[test]
#[ignore = "needs internet access (UDP/1253 to 77.88.8.8)"]
fn udp_alt_port_resolver() {
    let r = resolve_udp("example.com", "77.88.8.8:1253".parse().unwrap(), T);
    assert!(!r.addrs().is_empty(), "{r:?}");
}

#[test]
#[ignore = "needs internet access"]
fn tls_to_cloudflare() {
    let ip = first_v4(&resolve_doh("cloudflare.com", T));
    let r = probe_tls(SocketAddr::new(ip, 443), "cloudflare.com", T);
    match &r.outcome {
        ProbeOutcome::Ok { detail, .. } => assert!(detail.starts_with("TLSv1."), "{detail}"),
        other => panic!("{other:?}"),
    }
}

#[test]
#[ignore = "needs internet access"]
fn tls_wrong_sni_is_cert_error() {
    // GitHub does not host example.com: its certificate cannot match.
    let ip = first_v4(&resolve_doh("github.com", T));
    let r = probe_tls(SocketAddr::new(ip, 443), "example.com", T);
    assert!(
        matches!(
            r.outcome,
            ProbeOutcome::CertError(_) | ProbeOutcome::Alert(_)
        ),
        "{r:?}"
    );
}

#[test]
#[ignore = "needs internet access"]
fn http_to_example_com() {
    let ip = first_v4(&resolve_doh("example.com", T));
    let r = probe_http(SocketAddr::new(ip, 80), "example.com", T);
    assert!(r.outcome.is_ok(), "{r:?}");
}

#[test]
#[ignore = "needs internet access"]
fn check_example_com() {
    let opts = CheckOptions {
        http: true,
        timeout: T,
        ..CheckOptions::default()
    };
    let report = check_domain("https://example.com/", &opts);
    println!("{report:#?}");
    assert_eq!(report.domain, "example.com");
    assert!(report.dns.chosen.is_some());
    assert!(
        report.tls.as_ref().is_some_and(|t| t.outcome.is_ok()),
        "{report:?}"
    );
    assert!(
        matches!(report.blocking, Blocking::None | Blocking::Dns),
        "{report:?}"
    );
}

#[test]
#[ignore = "needs internet access"]
fn check_many_mixed() {
    let domains = vec![
        "example.com".to_string(),
        "cloudflare.com".into(),
        "does-not-exist-7f3a9c.example".into(),
    ];
    let reports = check_many(
        &domains,
        &CheckOptions {
            timeout: T,
            ..CheckOptions::default()
        },
    );
    for r in &reports {
        println!("{}: {} {:?}", r.domain, r.blocking.label(), r.advice);
    }
    assert_eq!(reports.len(), 3);
    assert_eq!(reports[2].blocking, Blocking::Unknown);
    assert!(
        reports[2].advice.iter().any(|l| l.contains("NXDOMAIN")),
        "{:?}",
        reports[2]
    );
}

struct NoopCtrl {
    clears: u32,
}

impl BypassController for NoopCtrl {
    fn apply(&mut self, _strategy: &str) -> anyhow::Result<()> {
        Ok(())
    }
    fn clear(&mut self) -> anyhow::Result<()> {
        self.clears += 1;
        Ok(())
    }
}

#[test]
#[ignore = "needs internet access"]
fn tune_reachable_domain_is_already_ok() {
    let opts = TuneOptions {
        domains: vec!["example.com".into()],
        candidates: vec!["split(pos=1)".into()],
        protocol: TuneProtocol::Tls,
        attempts: 1,
        timeout: T,
        stop_at_first: true,
        check: CheckOptions::default(),
    };
    let mut ctrl = NoopCtrl { clears: 0 };
    let report = tune(&mut ctrl, &opts, &mut |p| println!("{p:?}"));
    assert_eq!(report.already_ok, vec!["example.com".to_string()]);
    assert!(report.results.is_empty());
    assert!(ctrl.clears >= 2);
}
