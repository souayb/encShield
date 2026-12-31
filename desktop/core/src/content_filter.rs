//! Site categories for domain names seen on the network. Today: adult content.
//!
//! A name is adult when it, or any parent domain, is on the bundled list (`data/adult-domains.txt`,
//! Sinfonietta's MIT-licensed hosts list, about 54,000 domains) or uses an adult-only top-level
//! domain (`.xxx`, `.porn`, `.adult`, `.sex`). Matching is local: names are never sent anywhere.

use std::collections::HashSet;
use std::sync::OnceLock;

const ADULT_DOMAINS: &str = include_str!("../data/adult-domains.txt");
const ADULT_TLDS: [&str; 4] = ["xxx", "porn", "adult", "sex"];

pub const ADULT: &str = "adult";

fn adult_set() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| {
        ADULT_DOMAINS
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect()
    })
}

/// `true` when `host` (a domain name, any case, optionally with a trailing dot) is an adult site.
pub fn is_adult(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    if host
        .rsplit('.')
        .next()
        .is_some_and(|tld| ADULT_TLDS.contains(&tld))
    {
        return true;
    }
    let set = adult_set();
    // The name itself, then each parent domain down to two labels (`a.b.example.com` → `example.com`).
    let mut rest = host.as_str();
    loop {
        if set.contains(rest) {
            return true;
        }
        match rest.split_once('.') {
            Some((_, parent)) if parent.contains('.') => rest = parent,
            _ => return false,
        }
    }
}

/// The category of `host`, if it has one (`"adult"`).
pub fn category(host: &str) -> Option<&'static str> {
    is_adult(host).then_some(ADULT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_listed_domains_and_subdomains() {
        assert!(is_adult("pornhub.com"));
        assert!(is_adult("www.pornhub.com"));
        assert!(is_adult("ev-h.phncdn.pornhub.com."));
        assert!(is_adult("XVIDEOS.COM"));
        assert!(is_adult("cdn77.xnxx.com"));
    }

    #[test]
    fn matches_adult_tlds() {
        assert!(is_adult("anything.xxx"));
        assert!(is_adult("example.porn"));
    }

    #[test]
    fn leaves_other_sites_alone() {
        for host in [
            "apple.com",
            "github.com",
            "www.google.com",
            "sussex.ac.uk",
            "essex.gov.uk",
            "middlesex.edu",
            "com",
            "",
            "104.16.1.1",
        ] {
            assert!(!is_adult(host), "{host}");
        }
        // A parent match stops at two labels: an unrelated `.co.uk` site isn't matched through `co.uk`.
        assert!(!is_adult("shop.co.uk"));
        assert_eq!(category("pornhub.com"), Some(ADULT));
        assert_eq!(category("apple.com"), None);
    }

    #[test]
    fn list_is_well_formed() {
        let set = adult_set();
        assert!(set.len() > 40_000, "{}", set.len());
        assert!(set
            .iter()
            .all(|d| d.contains('.') && !d.starts_with("www.") && *d == d.to_ascii_lowercase()));
    }
}
