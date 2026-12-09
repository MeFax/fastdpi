//! Recognising censorship in plain HTTP responses.
//!
//! Auto mode uses these rules to judge a host's answers, and
//! `fastdpi check --http` uses [`block_page_redirect`] to judge redirects,
//! so the diagnosis and the engine agree.
//!
//! A response counts against a host when it is HTTP 451 (unavailable for
//! legal reasons, which several Russian ISPs inject verbatim) or a redirect
//! that *looks like a block page*. Ordinary redirects never count, however
//! far they go: `bit.ly` sending the browser to a news site, a site moving
//! to `https://` or to a login domain. A redirect looks like a block page
//! when it leaves the requested site (compared by registrable domain, see
//! [`crate::psl`]) and
//!
//! 1. points at an IP literal: ISP stub pages are typically served from a
//!    bare address (Türk Telekom's 195.175.254.2, Iran's 10.10.34.34,
//!    Beltelecom's 82.209.230.23, ...), and real sites essentially never
//!    send visitors to one;
//! 2. or points at a host known to serve nothing but block pages
//!    ([`BLOCK_PAGE_HOSTS`]);
//! 3. or points below a registrable domain through a label that names the
//!    block (`blocked.mts.ru`, `zapret-info.tis-dialog.ru`,
//!    [`BLOCK_LABEL_TOKENS`]);
//! 4. or has a path segment that names the block (`/blocked/`,
//!    `/zapret.html`, `/guvenli_internet_uyari`, [`BLOCK_PATH_SEGMENTS`]).
//!
//! Sources. The hosts, labels and paths come from the `header.location`
//! fingerprints of OONI's block page database,
//! <https://github.com/ooni/blocking-fingerprints> (`fingerprints_http.csv`,
//! fetched 2026-12-04); the fingerprint names are given next to each entry.
//! Türkiye's DNS-level blocks answer with 195.175.254.2 (Türk Telekom) per
//! OONI's reports, e.g. <https://ooni.org/post/2025-turkiye-throttling-social-media/>
//! and <https://explorer.ooni.org/findings/2024-turkiye-blocked-instagram>;
//! redirects there are caught by the IP literal rule. Iran's national block
//! page is framed from 10.10.34.34-36 and peyvandha.ir (OONI `ooni.ir_0`,
//! `ooni.ir_3`). Russia's federal TSPU boxes reset or stall connections
//! rather than redirect; the redirects come from ISP stub pages for the
//! Roskomnadzor registry (`blocklist.rkn.gov.ru`, `cp.b_nat_ru_rkn_location`).

use crate::psl;

/// An HTTP response that looks like censorship.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BlockedResponse {
    pub reason: String,
    /// Based on a redirect alone: never enough to auto-list a host.
    pub redirect: bool,
}

/// Hosts (and their subdomains) that only serve block pages, where the
/// label rule does not already catch them.
const BLOCK_PAGE_HOSTS: &[&str] = &[
    // Russia: the Roskomnadzor registry (cp.b_nat_ru_rkn_location) and ISP
    // stubs whose names do not say "block".
    "blocklist.rkn.gov.ru",
    "warning.rt.ru",              // Rostelecom (ooni.ru_6)
    "t2blocked.com",              // Tele2 (cl.isp_ru_tele2_forward_1)
    "site-blocked.ru",            // e-Light, Goodline (ooni.ru_9)
    "m.megafonpro.ru",            // MegaFon (ooni.ru_74)
    "fz139.ttk.ru",               // TransTeleCom (ooni.ru_29)
    "unblock.mts.ru",             // MTS (ooni.ru_79)
    "erblock.crimea.com",         // CrelCom (ooni.ru_2)
    "you-shall-not-pass.is74.ru", // Intersvyaz (ooni.ru_69)
    // Iran: the national block page (ooni.ir_3).
    "peyvandha.ir",
    // Indonesia: Trust Positif, the national filter (ooni.id_0, ooni.id_1,
    // ooni.id_2, cp.b_nat_id_kominfo_location, ooni.id_lamanlabuh_kominfo).
    "internet-positif.org",
    "internetpositif.uzone.id",
    "mercusuar.uzone.id",
    "trustpositif.kominfo.go.id",
    "lamanlabuh.aduankonten.id",
    // South Korea: KCSC warning page (ooni.kr_2).
    "warning.or.kr",
    // Thailand: MDES and AIS court-order pages (cp.b_nat_th_illegal_location,
    // ooni.th_4).
    "illegal.mdes.go.th",
    "prohibit.ais-idc.com",
    // United Kingdom: court-ordered blocks (cp.b_nat_uk_redirect_302_satellite).
    "ukispcourtorders.co.uk",
    // Uzbekistan: national registry (ooni.uz_0).
    "reestr.mitc.uz",
    // Lithuania (cp.b_nat_lt_1_satellite, cp.b_nat_lt_2_satellite).
    "blokuojama.lpt.lt",
    "stop.rtk.lt",
    // Belgium: gaming commission (cp.b_nat_be_redirect_satellite).
    "webstop.gamingcommission.be",
    // Germany: CUII copyright blocks (cp.c_isp_gr_cuii_copyright_satellite).
    "notice.cuii.info",
];

/// Words that, as a `-`-separated part of a label *below* the registrable
/// domain, mark an ISP's block page host: `blocked.mts.ru` (MTS,
/// cl.isp_ru_mts_forward), `block.rt.ru` (Rostelecom, ooni.ru_25),
/// `blackhole.beeline.ru` (Beeline), `forbidden.yota.ru` (Yota, ooni.ru_64),
/// `lawfilter.ertelecom.ru` (Dom.ru), `zapret.2090000.ru` (Novotelecom,
/// ooni.ru_11), `zapret-info.tis-dialog.ru` (ooni.ru_24), `deny.cifra1.ru`
/// (ooni.ru_60), `rkn.pakt.ru` (ooni.ru_46), `blacklist.planeta.tc`
/// (ooni.ru_15), `blocked.triolan.com.ua` (ooni.ua_1), `blockpage.xl.co.id`
/// (ooni.id_35), `restricted.tri.co.id` (ooni.id_36), `block-no.altibox.net`
/// (ooni.no_0). Registrable labels are left alone, so `block.xyz` (a real
/// company) is not a block page.
const BLOCK_LABEL_TOKENS: &[&str] = &[
    "block",
    "blocked",
    "blockpage",
    "blacklist",
    "blackhole",
    "zapret",
    "forbidden",
    "deny",
    "denied",
    "rkn",
    "lawfilter",
    "restricted",
];

/// Whole path segments (file extension ignored) that name the block:
/// `rinet.ru/blocked/` (ooni.ru_22), `ufanet.ru/blocking.html` (ooni.ru_77),
/// `metro-set.ru/zapret` (cp.c_isp_ru_metronet_location),
/// `sovatelecom.ru/ZAPRET.html`, `miranda-media.ru/stop_rkn`,
/// `internet.mts.by/blocked/` (ooni.by_2),
/// `bilgi.turktelekom.com.tr/guvenli_internet_uyari` (Türk Telekom's
/// "safe internet" warning, ooni.tr_3), `hotspot.vodafone.de/access_denied.html`
/// (ooni.de_3), Palo Alto `urlblock.php` and squidGuard `sgerror.php`
/// (cl.prod_paloaltonetworks_forward, cl.prod_squid_error_forward). Whole
/// segments only: a news article slug such as `/twitter-blocked-in-turkey`
/// is not a block page.
const BLOCK_PATH_SEGMENTS: &[&str] = &[
    "blocked",
    "blockpage",
    "blocking",
    "zapret",
    "stop_rkn",
    "guvenli_internet_uyari",
    "access_denied",
    "access-denied",
    "urlblock",
    "sgerror",
];

/// `block.html`, `block.php`, ... (megion.biz/block.html, sv-en.ru/block.php,
/// dtel.ru/block.htm): `block` only counts as a file name, since `/block/`
/// is common in blockchain explorers.
const BLOCK_FILE_STEMS: &[&str] = &["block"];

/// Classifies an HTTP response to a request for `host`.
pub(crate) fn classify_response(status: u16, location: Option<&str>, host: Option<&str>) -> Option<BlockedResponse> {
    if status == 451 {
        return Some(BlockedResponse { reason: "HTTP 451 (unavailable for legal reasons)".into(), redirect: false });
    }
    if !(300..400).contains(&status) {
        return None;
    }
    let reason = block_page_redirect(location?, host)?;
    Some(BlockedResponse { reason, redirect: true })
}

/// Why a redirect to `location` (the raw `Location` header) from a request
/// for `host` looks like a block page, or None for an ordinary redirect
/// (see the module docs).
pub fn block_page_redirect(location: &str, host: Option<&str>) -> Option<String> {
    let location = location.trim();
    if !names_a_server(location) {
        return None;
    }
    let target = fastdpi_hostlist::normalize_host_input(location)?;
    let requested = host.and_then(fastdpi_hostlist::normalize_host_input);
    if requested.as_deref().is_some_and(|h| psl::same_site(&target, h)) {
        return None;
    }
    let why = if psl::is_ip_literal(&target) {
        "an IP address"
    } else if is_known_block_host(&target) {
        "a known block page host"
    } else if has_block_label(&target) {
        "a block page host name"
    } else if has_block_path(location) {
        "a block page path"
    } else {
        return None;
    };
    Some(format!("redirected to a block page ({why}): {target}"))
}

/// Whether a browser that followed `location` from a plain `http://` page
/// would leave the server: true for an absolute URL and a scheme-relative
/// one, false for a relative redirect, which stays on the same server.
/// Parsed as browsers parse it (WHATWG URL): `\` is a `/`, so `\\host`
/// and `http:\\host` name a server; `http:path`, with the page's own
/// scheme and fewer than two slashes, is a relative path.
fn names_a_server(location: &str) -> bool {
    let location: String = location.chars().filter(|c| !matches!(c, '\t' | '\n' | '\r')).collect();
    if fastdpi_hostlist::is_scheme_relative(&location) {
        return true;
    }
    match location.split_once(':') {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") => fastdpi_hostlist::is_scheme_relative(rest),
        Some((scheme, _)) => is_scheme(scheme),
        None => false,
    }
}

/// RFC 3986 scheme: a letter followed by letters, digits, `+`, `-` or `.`.
fn is_scheme(scheme: &str) -> bool {
    scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

fn is_known_block_host(host: &str) -> bool {
    BLOCK_PAGE_HOSTS
        .iter()
        .any(|&known| host.strip_suffix(known).is_some_and(|rest| rest.is_empty() || rest.ends_with('.')))
}

fn has_block_label(host: &str) -> bool {
    let Some(site) = psl::registrable_domain(host) else { return false };
    let Some(subdomain) = host.strip_suffix(site).and_then(|h| h.strip_suffix('.')) else { return false };
    subdomain.split(['.', '-']).any(|token| BLOCK_LABEL_TOKENS.contains(&token))
}

fn has_block_path(location: &str) -> bool {
    // As browsers read http and https URLs: a backslash is a slash.
    let location = location.replace('\\', "/");
    let after_scheme = match location.split_once(':') {
        Some((scheme, rest)) if is_scheme(scheme) => rest,
        _ => location.as_str(),
    };
    let after_slashes = after_scheme.trim_start_matches('/');
    let Some(slash) = after_slashes.find('/') else { return false };
    let path = &after_slashes[slash..];
    let path = &path[..path.find(['?', '#']).unwrap_or(path.len())];
    path.split('/').filter(|s| !s.is_empty()).any(|segment| {
        let segment = segment.to_ascii_lowercase();
        let (stem, has_extension) = match segment.rsplit_once('.') {
            Some((stem, ext))
                if !ext.is_empty() && ext.len() <= 5 && ext.bytes().all(|b| b.is_ascii_alphanumeric()) =>
            {
                (stem, true)
            }
            _ => (segment.as_str(), false),
        };
        BLOCK_PATH_SEGMENTS.contains(&stem) || (has_extension && BLOCK_FILE_STEMS.contains(&stem))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blocked(location: &str, host: &str) -> bool {
        block_page_redirect(location, Some(host)).is_some()
    }

    #[test]
    fn ordinary_redirects_are_not_block_pages() {
        // URL shorteners and moved sites: the bug that auto-listed bit.ly.
        assert!(!blocked("https://www.example.com/article", "bit.ly"));
        assert!(!blocked("https://news.example.org/2024/twitter-blocked-in-turkey", "bit.ly"));
        assert!(!blocked("https://www.youtube.com/watch?v=x", "youtu.be"));
        // Same site, multi-label public suffixes included.
        assert!(!blocked("https://www.bbc.co.uk/", "bbc.co.uk"));
        assert!(!blocked("https://giris.turkiye.gov.tr/", "www.turkiye.gov.tr"));
        assert!(!blocked("https://www.hurriyet.com.tr/", "hurriyet.com.tr"));
        assert!(!blocked("/login", "example.com"));
        assert!(!blocked("login.html", "example.com"));
        // A blockchain explorer path and a company called Block.
        assert!(!blocked("https://explorer.example/block/800000", "btc.example"));
        assert!(!blocked("https://block.xyz/", "squareup.com"));
        // A redirect within the same IP.
        assert!(!blocked("http://192.0.2.7/login", "192.0.2.7"));
        // Garbage.
        assert!(!blocked("http://", "example.com"));
    }

    #[test]
    fn ip_literal_targets() {
        assert!(blocked("http://195.175.254.2/", "twitter.com"));
        assert!(blocked("http://10.10.34.34/?type=Invalid", "example.com"));
        assert!(blocked("http://[d0::11]/", "example.com"));
        assert!(blocked("http://82.209.230.23", "example.by"));
        assert!(blocked("//62.112.121.68/", "example.ru"));
        assert!(blocked("http://user@95.213.254.253:8080/x", "example.ru"));
        assert!(blocked("http://192.0.2.7/", "192.0.2.8"));
        let reason = block_page_redirect("http://195.175.254.2/", Some("twitter.com")).unwrap();
        assert!(reason.contains("IP address") && reason.contains("195.175.254.2"), "{reason}");
    }

    #[test]
    fn known_block_page_hosts() {
        assert!(blocked("http://warning.rt.ru/?id=17", "rutracker.org"));
        assert!(blocked("http://blocklist.rkn.gov.ru/", "example.com"));
        assert!(blocked("http://t2blocked.com/", "example.com"));
        assert!(blocked("http://www.warning.or.kr/", "example.com"));
        assert!(blocked("https://trustpositif.kominfo.go.id/", "reddit.com"));
        assert!(blocked("http://peyvandha.ir/1-2.html", "example.com"));
        // Suffix matching respects label boundaries.
        assert!(!blocked("http://notwarning.rt.ru.example.com/", "example.org"));
        assert!(!blocked("http://xwarning.rt.ru/", "example.org"));
    }

    #[test]
    fn block_page_host_names_and_paths() {
        assert!(blocked("http://blocked.mts.ru/?host=x", "example.com"));
        assert!(blocked("http://block.ip.center.rt.ru/", "example.com"));
        assert!(blocked("http://zapret-info.tis-dialog.ru/", "example.com"));
        assert!(blocked("http://blackhole.beeline.ru/", "example.com"));
        assert!(blocked("http://lawfilter.ertelecom.ru/", "example.com"));
        assert!(blocked("http://blocked.triolan.com.ua/", "example.com"));
        assert!(blocked("http://bilgi.turktelekom.com.tr/guvenli_internet_uyari?url=x", "example.com"));
        assert!(blocked("http://rinet.ru/blocked/index.html", "example.com"));
        assert!(blocked("https://www.ufanet.ru/blocking.html", "example.com"));
        assert!(blocked("http://www.metro-set.ru/zapret", "example.com"));
        assert!(blocked("http://sovatelecom.ru/ZAPRET.html", "example.com"));
        assert!(blocked("http://megion.biz/block.html", "example.com"));
        assert!(blocked("https://hotspot.vodafone.de/access_denied.html", "example.com"));
        // Same words inside an article slug or a registrable name are fine.
        assert!(!blocked("https://news.example/blocked-sites-list", "t.co"));
        assert!(!blocked("https://blocked.com/", "t.co"));
        // The query does not count.
        assert!(!blocked("https://www.example.com/?q=blocked", "t.co"));
    }

    /// The target is the host a browser goes to: for http and https a
    /// backslash is a slash (WHATWG URL), so `http://a\@b/` goes to `a`.
    #[test]
    fn backslashes_parse_like_in_browsers() {
        assert!(blocked("http://195.175.254.2\\@example.com/", "example.com"));
        assert!(!blocked("http://www.example.com\\@195.175.254.2/", "example.com"));
        assert!(blocked("http:\\\\195.175.254.2\\", "example.com"));
        assert!(blocked("\\\\195.175.254.2/", "example.com"));
        assert!(blocked("/\\195.175.254.2/", "example.com"));
        assert!(blocked("http:///195.175.254.2/", "example.com"));
        assert!(blocked("http://rinet.ru\\blocked\\index.html", "example.com"));
        // A relative path stays relative.
        assert!(!blocked("\\login", "example.com"));
        assert!(!blocked("http:195.175.254.2", "example.com"));
    }

    #[test]
    fn response_classification() {
        let sign = classify_response(451, None, Some("example.com")).unwrap();
        assert!(!sign.redirect && sign.reason.contains("451"));
        let sign = classify_response(302, Some("http://195.175.254.2/"), Some("example.com")).unwrap();
        assert!(sign.redirect);
        assert_eq!(classify_response(302, Some("https://example.org/"), Some("bit.ly")), None);
        assert_eq!(classify_response(200, Some("http://195.175.254.2/"), Some("example.com")), None);
        assert_eq!(classify_response(301, None, Some("example.com")), None);
        // No Host header: only the target can tell.
        assert!(classify_response(302, Some("http://195.175.254.2/"), None).is_some());
        assert!(classify_response(302, Some("https://example.org/"), None).is_none());
    }
}
