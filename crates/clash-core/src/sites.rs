//! Which part of a name belongs to one owner, by the public suffix list.

/// The part of a host that belongs to one owner: `example.com` of `www.example.com`, and `example.co.uk` of
/// `www.example.co.uk`. There is none if all of it belongs to several.
pub fn site(host: &str) -> Option<&str> {
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return None;
    }
    let shared = psl::suffix(host.as_bytes())?;
    let rest = host.len().checked_sub(shared.as_bytes().len() + 1)?;
    let start = host.get(..rest)?.rfind('.').map_or(0, |dot| dot + 1);
    host.get(start..)
}

#[cfg(test)]
mod tests {
    use super::site;

    #[test]
    fn a_site_is_what_one_owner_has() {
        for (host, wanted) in [
            ("www.example.com", Some("example.com")),
            ("example.com", Some("example.com")),
            ("com", None),
            ("localhost", None),
            ("", None),
            ("a.b.example.co.uk", Some("example.co.uk")),
            ("example.co.uk", Some("example.co.uk")),
            ("co.uk", None),
            // The length of a label says nothing.
            ("www.abc.de", Some("abc.de")),
            ("img.abc.de", Some("abc.de")),
            ("a0.io", Some("a0.io")),
            // Each of these pages is of someone else.
            ("www.one.github.io", Some("one.github.io")),
            ("github.io", None),
            // A rule for whatever is in front, and what it leaves out.
            ("a.b.c.ck", Some("b.c.ck")),
            ("c.ck", None),
            ("a.www.ck", Some("www.ck")),
            ("www.ck", Some("www.ck")),
            // Nobody has made a rule for this one.
            ("a.b.nobody", Some("b.nobody")),
            ("ä.b.ö", Some("b.ö")),
            (".example.com", None),
            ("example.com.", None),
            ("a..example.com", None),
        ] {
            assert_eq!(site(host), wanted, "{host}");
        }
    }
}
