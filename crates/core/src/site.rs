//! Decides which entries may be offered for a web page.

/// A page's origin, as reported by the browser.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Site {
    pub host: String,
    /// Whether the connection is protected: https, or this computer itself.
    pub secure: bool,
}

/// Browsers report hosts in ASCII ("xn--..." for anything else), so a
/// look-alike letter can never compare or display as the real one.
fn valid_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && !h.starts_with('.')
        && !h.contains("..")
        && h.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
}

fn strip_port(h: &str) -> &str {
    match h.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => h,
    }
}

impl Site {
    /// Accepts exactly `scheme://host[:port]`.
    pub fn parse(origin: &str) -> Option<Self> {
        let (secure, rest) = match origin.split_once("://")? {
            ("https", r) => (true, r),
            ("http", r) => (false, r),
            _ => return None,
        };
        let host = strip_port(rest);
        valid_host(host).then(|| Self {
            host: host.to_owned(),
            secure: secure || host == "localhost" || host == "127.0.0.1",
        })
    }

    /// Whether an entry saved with `url` belongs to this site: the same host,
    /// or a parent domain of it. An entry for "google.com" serves
    /// "accounts.google.com", never the other way round.
    pub fn matches(&self, url: &str) -> bool {
        // Someone on the network can fake the unprotected version of a site.
        if !self.secure && url.trim().to_ascii_lowercase().starts_with("https:") {
            return false;
        }
        let Some(saved) = entry_host(url) else { return false };
        self.host == saved
            || (saved.contains('.')
                && !saved.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                && !SHARED.contains(&saved.as_str())
                && self.host.strip_suffix(&saved).is_some_and(|p| p.ends_with('.')))
    }
}

/// Domains whose subdomains belong to unrelated people. Entries for these only
/// match exactly. Not exhaustive; it covers what a user might save by accident.
const SHARED: [&str; 22] = [
    "com.vn", "net.vn", "org.vn", "edu.vn", "gov.vn", "co.uk", "co.jp", "co.kr", "com.au", "com.cn", "com.sg",
    "github.io", "gitlab.io", "blogspot.com", "wordpress.com", "web.app", "firebaseapp.com", "vercel.app",
    "netlify.app", "pages.dev", "workers.dev", "herokuapp.com",
];

/// The host of whatever was typed into an entry's address field.
fn entry_host(url: &str) -> Option<String> {
    let s = url.trim();
    let s = s.split_once("://").map_or(s, |(_, r)| r);
    let s = s.split(['/', '?', '#', '\\']).next()?;
    if s.contains('@') {
        return None;
    }
    let s = strip_port(s).to_ascii_lowercase();
    let s = s.strip_prefix("www.").unwrap_or(&s);
    valid_host(s).then(|| s.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on(origin: &str, url: &str) -> bool {
        Site::parse(origin).unwrap().matches(url)
    }

    #[test]
    fn same_site() {
        assert!(on("https://github.com", "https://github.com/login"));
        assert!(on("https://www.github.com", "github.com"));
        assert!(on("https://github.com", "WWW.GitHub.com"));
        assert!(on("https://accounts.google.com", "google.com"));
        assert!(on("http://localhost:3000", "localhost"));
        assert!(on("http://192.168.1.1", "http://192.168.1.1/admin"));
    }

    #[test]
    fn look_alikes_and_neighbours() {
        for (origin, url) in [
            ("https://evilgithub.com", "github.com"),
            ("https://github.com.evil.vn", "github.com"),
            ("https://mail.google.com", "accounts.google.com"),
            ("https://google.com", "accounts.google.com"),
            ("https://evil.com", "https://github.com@evil.com"),
            ("https://evil.com", "com"),
            ("https://evil.com.vn", "com.vn"),
            ("https://evil.github.io", "github.io"),
            ("https://9.192.168.1.1", "192.168.1.1"),
            ("https://evil.com", ""),
            ("http://github.com", "https://github.com"),
            ("https://xn--gthub-cta.com", "gıthub.com"),
        ] {
            assert!(!on(origin, url), "{url} offered on {origin}");
        }
    }

    #[test]
    fn strange_origins_are_refused() {
        for o in ["", "null", "file://", "https://", "https://a/b", "https://u@a.com", "https://A.com", "ftp://a.com",
            "https://a..com", "https://.com", "https://a.com:x", "https://[::1]", "https://a.com\n"]
        {
            assert!(Site::parse(o).is_none(), "{o:?} accepted");
        }
    }

    #[test]
    fn security_of_the_connection() {
        assert!(Site::parse("https://a.vn").unwrap().secure);
        assert!(!Site::parse("http://a.vn").unwrap().secure);
        assert!(Site::parse("http://localhost:8080").unwrap().secure);
    }
}
