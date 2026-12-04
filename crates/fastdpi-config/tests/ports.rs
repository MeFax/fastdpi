use fastdpi_config::PortSet;

fn ports(s: &str) -> PortSet {
    s.parse().unwrap_or_else(|e| panic!("{s}: {e}"))
}

#[test]
fn parse_normalize_and_print() {
    assert_eq!(ports("443").to_string(), "443");
    assert_eq!(ports(" 80 , 8080 ").to_string(), "80, 8080");
    assert_eq!(ports("50000-65535,443").to_string(), "443, 50000-65535");
    assert_eq!(ports("1-10, 5-20, 21, 30").ranges(), &[(1, 21), (30, 30)]);
    assert_eq!(ports("65535, 65534").ranges(), &[(65534, 65535)]);
    assert_eq!(ports("443, 443").ranges(), &[(443, 443)]);
    assert!(ports("").is_empty());
    assert_eq!(ports("1-65535").len(), 65535);
    for s in ["443", "80, 8080", "443, 50000-65535", "1-21, 30"] {
        assert_eq!(ports(s).to_string().parse::<PortSet>().unwrap(), ports(s));
    }
}

#[test]
fn rejects_garbage() {
    for bad in ["0", "65536", "-1", "80-", "-80", "90-80", "80,,81", "http", "1.5", "80 81"] {
        assert!(bad.parse::<PortSet>().is_err(), "{bad:?}");
    }
}

#[test]
fn membership_and_filter() {
    let set = ports("443, 50000-65535");
    assert!(set.contains(443) && set.contains(50000) && set.contains(65535));
    assert!(!set.contains(444) && !set.contains(49999));
    assert_eq!(
        set.filter_expr("tcp.DstPort"),
        "(tcp.DstPort == 443 or (tcp.DstPort >= 50000 and tcp.DstPort <= 65535))"
    );
    assert_eq!(ports("53").filter_expr("udp.DstPort"), "(udp.DstPort == 53)");
    assert_eq!(PortSet::default().filter_expr("tcp.DstPort"), "false");
}

#[test]
fn from_ranges_normalizes() {
    let set = PortSet::from_ranges([(100, 90), (1, 1), (2, 3), (65535, 65535)]);
    assert_eq!(set.ranges(), &[(1, 3), (90, 100), (65535, 65535)]);
}

#[test]
fn serde_forms() {
    #[derive(serde::Deserialize, serde::Serialize, PartialEq, Debug)]
    struct Doc {
        ports: PortSet,
    }
    let parse = |s: &str| toml::from_str::<Doc>(s).map(|d| d.ports);
    assert_eq!(parse("ports = 443").unwrap(), ports("443"));
    assert_eq!(parse("ports = \"80, 8080-8090\"").unwrap(), ports("80, 8080-8090"));
    assert_eq!(parse("ports = [80, \"443\", \"50000-50010\"]").unwrap(), ports("80, 443, 50000-50010"));
    assert_eq!(parse("ports = []").unwrap(), PortSet::default());
    assert!(parse("ports = 0").is_err());
    assert!(parse("ports = 70000").is_err());
    assert!(parse("ports = -5").is_err());
    assert!(parse("ports = true").is_err());
    assert!(parse("ports = \"x\"").unwrap_err().to_string().contains("invalid port"));
    let text = toml::to_string(&Doc { ports: ports("443, 50000-65535") }).unwrap();
    assert_eq!(text.trim(), "ports = \"443, 50000-65535\"");
}

#[test]
fn intersection() {
    let shared = |a: &str, b: &str| ports(a).intersection(&ports(b)).to_string();
    assert_eq!(shared("443", "80"), "");
    assert_eq!(shared("443", "443"), "443");
    assert_eq!(shared("80, 443, 8000-8100", "443, 8080-9000"), "443, 8080-8100");
    assert_eq!(shared("1-100, 200-300", "50-250"), "50-100, 200-250");
    assert_eq!(shared("1-65535", "80, 65535"), "80, 65535");
    assert_eq!(shared("", "80"), "");
    // Symmetric.
    assert_eq!(shared("50-250", "1-100, 200-300"), "50-100, 200-250");
}
