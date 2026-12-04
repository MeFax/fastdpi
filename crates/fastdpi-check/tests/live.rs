//! Checks against the real internet. Ignored by default:
//! `cargo test -p fastdpi-check --test live -- --ignored`

use fastdpi_check::{Blocking, CheckOptions, Resolution, check_domain, check_many, dns};
use std::time::Duration;

#[test]
#[ignore = "needs internet access"]
fn doh_resolves_a_well_known_name() {
    match dns::resolve_doh("one.one.one.one", Duration::from_secs(5)) {
        Resolution::Ok(addrs) => assert!(addrs.contains(&"1.1.1.1".parse().unwrap()), "{addrs:?}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(dns::resolve_doh("does-not-exist.invalid", Duration::from_secs(5)), Resolution::NxDomain);
}

#[test]
#[ignore = "needs internet access"]
fn an_unblocked_site_is_reachable() {
    let report = check_domain("example.com", &CheckOptions { http: true, ..CheckOptions::default() });
    assert!(report.tls.as_ref().unwrap().outcome.is_ok(), "{report:#?}");
    assert!(matches!(report.blocking, Blocking::None | Blocking::Dns), "{report:#?}");
}

#[test]
#[ignore = "needs internet access"]
fn many_keeps_the_input_order() {
    let domains = vec!["example.com".to_string(), "example.org".to_string(), "example.net".to_string()];
    let reports = check_many(&domains, &CheckOptions::default());
    let names: Vec<&str> = reports.iter().map(|r| r.domain.as_str()).collect();
    assert_eq!(names, ["example.com", "example.org", "example.net"]);
}
