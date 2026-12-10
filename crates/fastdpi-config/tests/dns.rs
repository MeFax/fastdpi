//! The `[dns]` keys that limit what the redirect takes.

use fastdpi_config::*;

fn dns(text: &str) -> Result<Profile, ConfigError> {
    let profile = parse_profile(&format!("name = \"t\"\n[dns]\n{text}"), "t.toml")?;
    profile.validate().map(|_| profile)
}

fn invalid_field(text: &str) -> String {
    match dns(text) {
        Err(ConfigError::Invalid { field, .. }) => field,
        other => panic!("{text}: {other:?}"),
    }
}

#[test]
fn defaults_leave_tunnels_alone_and_add_nothing() {
    let d = DnsConfig::default();
    assert!(d.exclude_tunnels);
    assert!(d.exclude_suffixes.is_empty() && d.exclude_servers.is_empty());
    // turkey redirects every query but inherits the exclusions.
    let turkey = parse_profile(builtin::get("turkey").unwrap(), "turkey.toml").unwrap();
    assert!(!turkey.dns.only_targets && turkey.dns.exclude_tunnels);
    let text = Profile::default().to_toml();
    assert!(text.contains("exclude-suffixes = []") && text.contains("exclude-tunnels = true"), "{text}");
}

#[test]
fn suffixes_are_normalized() {
    let p = dns(r#"exclude-suffixes = ["corp.example.com", ".AD.Example.org.", " vpn ", "_msdcs.x-y.test"]"#).unwrap();
    assert_eq!(p.dns.suffixes(), ["corp.example.com", "ad.example.org", "vpn", "_msdcs.x-y.test"]);
    for bad in ["", ".", "*.corp.example", "a..b", "şirket.local", "a b", "corp/24", &"x".repeat(64)] {
        let field = invalid_field(&format!("exclude-suffixes = [\"ok.example\", {bad:?}]"));
        assert_eq!(field, "dns.exclude-suffixes[1]", "{bad:?}");
    }
    let long = vec!["a".repeat(63); 4].join(".");
    assert_eq!(invalid_field(&format!("exclude-suffixes = [{long:?}]")), "dns.exclude-suffixes[0]");
}

#[test]
fn servers_take_addresses_blocks_and_ranges() {
    let p = dns(r#"exclude-servers = ["10.0.0.0/8", "192.168.1.53", "fd00::/8", "100.100.100.100-100.100.100.101"]"#)
        .unwrap();
    let servers = p.dns.servers();
    assert_eq!(servers.len(), 4);
    let ip = |s: &str| s.parse().unwrap();
    assert!(servers[0].contains(ip("10.1.2.3")) && !servers[0].contains(ip("11.0.0.1")));
    assert!(servers[2].contains(ip("fd12::53")) && !servers[2].contains(ip("fe80::1")));
    for bad in ["10.0.0.1:53", "[fd00::1]", "corp.example", "10.0.0.0/33"] {
        assert_eq!(invalid_field(&format!("exclude-servers = [{bad:?}]")), "dns.exclude-servers[0]", "{bad}");
    }
    assert!(dns("exclude-tunnels = false").is_ok_and(|p| !p.dns.exclude_tunnels));
}

#[test]
fn private_resolvers_are_the_gateway_only_unless_told_otherwise() {
    assert_eq!(DnsConfig::default().private_resolvers, PrivateResolvers::Gateway);
    // Profiles written before the key existed get the default.
    assert_eq!(dns("mode = \"redirect\"").unwrap().dns.private_resolvers, PrivateResolvers::Gateway);
    for (text, value) in
        [("gateway", PrivateResolvers::Gateway), ("all", PrivateResolvers::All), ("none", PrivateResolvers::Never)]
    {
        let p = dns(&format!("private-resolvers = {text:?}")).unwrap();
        assert_eq!(p.dns.private_resolvers, value, "{text}");
        assert!(p.to_toml().contains(&format!("private-resolvers = {text:?}")), "{text}");
    }
    assert!(dns("private-resolvers = \"some\"").is_err());
    assert!(Profile::default().to_toml().contains("private-resolvers = \"gateway\""));
}

#[test]
fn doh_mode_takes_https_urls_and_is_never_the_default() {
    for (name, text) in builtin::profiles() {
        let profile = parse_profile(text, name).unwrap();
        assert_ne!(profile.dns.mode, DnsMode::Doh, "{name}");
    }
    let p = dns("mode = \"doh\"").unwrap();
    let urls: Vec<String> = p.dns.doh_servers().into_iter().map(|s| s.url).collect();
    assert_eq!(urls, ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"]);
    let p = dns(r#"mode = "doh"
doh = ["https://dns.example:8443/q#192.0.2.53", "https://[2001:db8::1]/dns-query"]"#)
    .unwrap();
    let servers = p.dns.doh_servers();
    assert_eq!((servers[0].host.as_str(), servers[0].port), ("dns.example", 8443));
    assert_eq!(servers[1].addrs, ["2001:db8::1".parse::<std::net::IpAddr>().unwrap()]);
    // The profile round-trips.
    assert_eq!(parse_profile(&p.to_toml(), "t.toml").unwrap().dns, p.dns);

    assert_eq!(invalid_field("mode = \"doh\"\ndoh = []"), "dns.doh");
    assert_eq!(invalid_field(&format!("doh = [{}]", ["\"https://1.1.1.1/dns-query\""; 9].join(", "))), "dns.doh");
    // Entries are checked in every mode, as the other lists are.
    assert_eq!(invalid_field("doh = [\"https://1.1.1.1/dns-query\", \"https://dns.example/q\"]"), "dns.doh[1]");
    // doh mode falls back to the redirect upstream: it must be real,
    // unless the fallback is the system's resolver.
    assert_eq!(invalid_field("mode = \"doh\"\nupstream = \"0.0.0.0:53\""), "dns.upstream");
    let p = dns("mode = \"doh\"\nupstream = \"0.0.0.0:0\"\ndoh-fallback = \"system\"").unwrap();
    assert_eq!(p.dns.doh_fallback, DohFallback::System);
    assert_eq!(DnsConfig::default().doh_fallback, DohFallback::Upstream);
    assert_eq!(
        invalid_field("mode = \"redirect\"\nupstream = \"0.0.0.0:0\"\ndoh-fallback = \"system\""),
        "dns.upstream"
    );

    // One server is listed once, by host and port.
    let twice = "doh = [\"https://1.1.1.1/dns-query\", \"https://1.1.1.1/other\"]";
    assert_eq!(invalid_field(twice), "dns.doh[1]");
    assert!(dns("doh = [\"https://1.1.1.1/dns-query\", \"https://1.1.1.1:8443/dns-query\"]").is_ok());
    // At most 16 addresses in all, at most 4 per entry.
    let entry = |i: usize, n: usize| {
        let addrs: Vec<String> = (0..n).map(|j| format!("192.0.2.{}", i * 4 + j)).collect();
        format!("\"https://h{i}.example/q#{}\"", addrs.join(","))
    };
    let list = |entries: Vec<String>| format!("doh = [{}]", entries.join(", "));
    assert!(dns(&list((0..4).map(|i| entry(i, 4)).collect())).is_ok());
    assert_eq!(invalid_field(&list((0..5).map(|i| entry(i, 4)).collect())), "dns.doh");
    assert_eq!(invalid_field(&list(vec![entry(0, 5)])), "dns.doh[0]");
}
