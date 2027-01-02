//! URLs as Go's `net/url` reads them, and refuses them: servers of a profile are written as URLs.

use crate::net;
use crate::rules::text::quote;

/// The parts of a URL. What was escaped is not any more.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Url {
    pub scheme: String,
    /// What follows the scheme if that is no slash.
    pub opaque: String,
    /// A name, and a password if there is a colon.
    pub user: Option<(String, Option<String>)>,
    /// With the port.
    pub host: String,
    pub path: String,
    /// What stands behind `?`, as it is written.
    pub query: String,
    pub fragment: String,
    /// Whether there is a `?` with nothing behind it.
    asks_nothing: bool,
    /// Path and fragment as they are written.
    written: (String, String),
    /// Whether the path follows the scheme with one slash.
    omits_host: bool,
}

/// The part of a URL that a text belongs to: each has letters of its own that mean something.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    User,
    Host,
    Zone,
    Path,
    Query,
    Fragment,
}

impl Part {
    /// Whether a byte may stand in this part as it is.
    fn has(self, byte: u8) -> bool {
        let in_host = matches!(self, Self::Host | Self::Zone);
        match byte {
            b'-' | b'_' | b'.' | b'~' => true,
            _ if byte.is_ascii_alphanumeric() => true,
            b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':'
            | b'[' | b']' | b'<' | b'>' | b'"'
                if in_host =>
            {
                true
            }
            b'$' | b'&' | b'+' | b',' | b'/' | b':' | b';' | b'=' | b'?' | b'@' => match self {
                Self::User => !b"@/?:".contains(&byte),
                Self::Path => byte != b'?',
                Self::Fragment => true,
                Self::Host | Self::Zone | Self::Query => false,
            },
            b'!' | b'(' | b')' | b'*' => self == Self::Fragment,
            _ => false,
        }
    }
}

/// A URL as the log may show it. Nothing of one that cannot be read, as nobody knows what is what in it.
pub fn shown(text: &str) -> String {
    Url::parse(text).map_or_else(|_| NO_URL.to_owned(), |url| url.without_secrets())
}

/// What is said of a URL that cannot be read.
pub const NO_URL: &str = "the address is no URL";

impl Url {
    /// Reads a URL. The error quotes it.
    pub fn parse(text: &str) -> Result<Self, String> {
        let (url, fragment) = text.split_once('#').unwrap_or((text, ""));
        let mut read =
            Self::without_fragment(url).map_err(|why| format!("parse {}: {why}", quote(url)))?;
        read.fragment = unescape(fragment, Part::Fragment)
            .map_err(|why| format!("parse {}: {why}", quote(text)))?;
        fragment.clone_into(&mut read.written.1);
        Ok(read)
    }

    /// Reads the URL in a request, in which a `#` means nothing.
    pub fn of_request(text: &str) -> Result<Self, String> {
        Self::without_fragment(text)
    }

    fn without_fragment(text: &str) -> Result<Self, String> {
        if text.bytes().any(|byte| byte < b' ' || byte == 0x7f) {
            return Err("net/url: invalid control character in URL".to_owned());
        }
        let mut url = Self::default();
        if text == "*" {
            text.clone_into(&mut url.path);
            return Ok(url);
        }
        let (scheme, rest) = scheme(text)?;
        url.scheme = scheme.to_ascii_lowercase();
        let (rest, query) = rest.split_once('?').unwrap_or((rest, ""));
        query.clone_into(&mut url.query);
        url.asks_nothing = query.is_empty() && text.ends_with('?');
        if !rest.starts_with('/') {
            if !scheme.is_empty() {
                rest.clone_into(&mut url.opaque);
                return Ok(url);
            }
            if rest
                .split('/')
                .next()
                .is_some_and(|first| first.contains(':'))
            {
                return Err("first path segment in URL cannot contain colon".to_owned());
            }
        }
        let has_authority = !scheme.is_empty() || !rest.starts_with("///");
        let path = match rest.strip_prefix("//") {
            Some(rest) if has_authority => {
                let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
                (url.user, url.host) = read_authority(&url.scheme, authority)?;
                path
            }
            _ => {
                url.omits_host = !scheme.is_empty();
                rest
            }
        };
        url.path = unescape(path, Part::Path)?;
        path.clone_into(&mut url.written.0);
        Ok(url)
    }
}

impl Url {
    /// The same page of another host, without query and fragment.
    pub fn with_host_alone(&self, host: String) -> Self {
        Self {
            scheme: self.scheme.clone(),
            user: self.user.clone(),
            host,
            path: self.path.clone(),
            ..Self::default()
        }
    }

    /// What a request asks its server for.
    pub fn path_and_query(&self) -> String {
        let path = as_written(&self.written.0, &self.path, Part::Path);
        let path = if path.starts_with('/') || path == "*" {
            path
        } else {
            format!("/{path}")
        };
        if self.query.is_empty() && !self.asks_nothing {
            path
        } else {
            format!("{path}?{}", self.query)
        }
    }

    /// The URL that a page at this one means by `place`.
    pub fn join(&self, place: &str) -> Result<Self, String> {
        let (scheme, host) = (&self.scheme, &self.host);
        if place.starts_with("//") {
            return Self::parse(&format!("{scheme}:{place}"));
        }
        if self::scheme(place).is_ok_and(|(scheme, _)| !scheme.is_empty()) {
            return Self::parse(place);
        }
        let end = place.find(['?', '#']).unwrap_or(place.len());
        let (path, rest) = place.split_at(end);
        let own = self.path_and_query();
        let own_path = own.split('?').next().unwrap_or_default();
        let path = if path.is_empty() {
            let query = if rest.starts_with('?') {
                ""
            } else {
                &own[own_path.len()..]
            };
            return Self::parse(&format!("{scheme}://{host}{own_path}{query}{rest}"));
        } else if path.starts_with('/') {
            path.to_owned()
        } else {
            let folder = own_path.rfind('/').map_or("/", |at| &own_path[..=at]);
            format!("{folder}{path}")
        };
        let mut parts: Vec<&str> = Vec::new();
        let mut all = path.split('/').skip(1).peekable();
        while let Some(part) = all.next() {
            let is_last = all.peek().is_none();
            match part {
                "." | ".." => {
                    if part == ".." {
                        parts.pop();
                    }
                    if is_last {
                        parts.push("");
                    }
                }
                part => parts.push(part),
            }
        }
        Self::parse(&format!("{scheme}://{host}/{}{rest}", parts.join("/")))
    }

    /// The host without its port and brackets.
    pub fn name(&self) -> &str {
        let name = self.name_and_port().0;
        let inner = name
            .strip_prefix('[')
            .and_then(|name| name.strip_suffix(']'));
        inner.unwrap_or(name)
    }

    /// The port, or nothing.
    pub fn port(&self) -> &str {
        self.name_and_port().1
    }

    fn name_and_port(&self) -> (&str, &str) {
        match self.host.rsplit_once(':') {
            Some((name, port)) if port.bytes().all(|byte| byte.is_ascii_digit()) => (name, port),
            _ => (&self.host, ""),
        }
    }

    /// The name of the user.
    pub fn user_name(&self) -> &str {
        self.user.as_ref().map_or("", |(name, _)| name)
    }

    /// The password of the user, if there is a colon.
    pub fn password(&self) -> Option<&str> {
        self.user.as_ref()?.1.as_deref()
    }

    /// The URL as an error may show it.
    pub fn without_password(&self) -> String {
        let name = escape(self.user_name(), Part::User);
        let shown = self.to_string();
        match self.password() {
            Some(_) => shown.replacen(&self.login(), &format!("{name}:***"), 1),
            None => shown,
        }
    }

    /// The URL as the log may show it. Behind `?` may be a token, and a name without a password may be one.
    pub fn without_secrets(&self) -> String {
        let mut shown = self.clone();
        if !shown.query.is_empty() {
            "***".clone_into(&mut shown.query);
        }
        shown.fragment.clear();
        shown.written.1.clear();
        shown.user.take_if(|(_, password)| password.is_none());
        shown.without_password()
    }

    /// The user as a URL has it: name, colon and password, with what means something escaped.
    pub fn login(&self) -> String {
        let mut login = escape(self.user_name(), Part::User);
        if let Some(password) = self.password() {
            login.push(':');
            login.push_str(&escape(password, Part::User));
        }
        login
    }
}

/// The parts of a query, `key=value` each. Of what cannot be read, the rest is taken.
#[derive(Debug, Default)]
pub struct Query(Vec<(String, String)>);

impl Query {
    /// Reads a query. Gives whether all of it could be read, too.
    pub fn parse(text: &str) -> (Self, bool) {
        if text.matches('&').count() >= 10_000 {
            return (Self::default(), false);
        }
        let (mut parts, mut whole) = (Vec::new(), true);
        for part in text.split('&').filter(|part| !part.is_empty()) {
            let (key, value) = part.split_once('=').unwrap_or((part, ""));
            let read = |text| unescape(text, Part::Query);
            match (read(key), read(value)) {
                (Ok(key), Ok(value)) if !part.contains(';') => parts.push((key, value)),
                _ => whole = false,
            }
        }
        (Self(parts), whole)
    }

    /// The first value of a key, or nothing.
    pub fn get(&self, key: &str) -> &str {
        self.all(key).next().unwrap_or_default()
    }

    /// All values of a key.
    pub fn all(&self, key: &str) -> impl Iterator<Item = &str> {
        let own = self.0.iter().filter(move |(name, _)| name == key);
        own.map(|(_, value)| value.as_str())
    }

    /// Takes a key out.
    pub fn remove(&mut self, key: &str) {
        self.0.retain(|(name, _)| name != key);
    }
}

/// Writes the parts sorted by their keys.
impl std::fmt::Display for Query {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut parts: Vec<_> = self.0.iter().collect();
        parts.sort_by_key(|(key, _)| key);
        let write = |(key, value): &(String, String)| {
            format!(
                "{}={}",
                escape(key, Part::Query),
                escape(value, Part::Query)
            )
        };
        let parts: Vec<_> = parts.into_iter().map(write).collect();
        f.write_str(&parts.join("&"))
    }
}

impl std::fmt::Display for Url {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if !self.scheme.is_empty() {
            write!(f, "{}:", self.scheme)?;
        }
        let path = match self.path.as_str() {
            "*" => "*".to_owned(),
            path => as_written(&self.written.0, path, Part::Path),
        };
        if !self.opaque.is_empty() {
            f.write_str(&self.opaque)?;
        } else {
            let has_host = !self.host.is_empty() || self.user.is_some();
            if has_host || (!self.scheme.is_empty() && !self.omits_host && !path.is_empty()) {
                f.write_str("//")?;
            }
            if self.user.is_some() {
                write!(f, "{}@", self.login())?;
            }
            f.write_str(&escape(&self.host, Part::Host))?;
            f.write_str(&path)?;
        }
        if !self.query.is_empty() || self.asks_nothing {
            write!(f, "?{}", self.query)?;
        }
        if !self.fragment.is_empty() {
            let fragment = as_written(&self.written.1, &self.fragment, Part::Fragment);
            write!(f, "#{fragment}")?;
        }
        Ok(())
    }
}

/// A part as it was written, if nothing in it has to be escaped. There are more ways than one to write the same.
fn as_written(written: &str, read: &str, part: Part) -> String {
    let allowed = |byte| part.has(byte) || b"!$&'()*+,;=:@[]%".contains(&byte);
    let is_same = || unescape(written, part).is_ok_and(|text| text == read);
    if !written.is_empty() && written.bytes().all(allowed) && is_same() {
        written.to_owned()
    } else {
        escape(read, part)
    }
}

fn scheme(text: &str) -> Result<(&str, &str), String> {
    for (at, byte) in text.bytes().enumerate() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' => {}
            b'0'..=b'9' | b'+' | b'-' | b'.' if at > 0 => {}
            b':' if at == 0 => return Err("missing protocol scheme".to_owned()),
            b':' => return Ok((&text[..at], &text[at + 1..])),
            _ => break,
        }
    }
    Ok(("", text))
}

type Authority = (Option<(String, Option<String>)>, String);

fn read_authority(scheme: &str, text: &str) -> Result<Authority, String> {
    let Some((user, host)) = text.rsplit_once('@') else {
        return Ok((None, read_host(scheme, text)?));
    };
    let host = read_host(scheme, host)?;
    let is_allowed = |c: char| c.is_ascii_alphanumeric() || "-._:~!$&'()*+,;=%@".contains(c);
    if !user.chars().all(is_allowed) {
        return Err("net/url: invalid userinfo".to_owned());
    }
    let user = match user.split_once(':') {
        Some((name, password)) => (
            unescape(name, Part::User)?,
            Some(unescape(password, Part::User)?),
        ),
        None => (unescape(user, Part::User)?, None),
    };
    Ok((Some(user), host))
}

fn read_host(scheme: &str, text: &str) -> Result<String, String> {
    let check_port = |port: &str| {
        let digits = port.strip_prefix(':').unwrap_or(port);
        let right = port.is_empty() || port.starts_with(':');
        if right && digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return Ok(());
        }
        Err(format!("invalid port {} after host", quote(port)))
    };
    match text.rfind('[') {
        Some(0) => {}
        Some(_) => return Err("invalid IP-literal".to_owned()),
        None => {
            if let (Some(first), Some(last)) = (text.find(':'), text.rfind(':')) {
                let strict = scheme == "http" || scheme == "https";
                check_port(&text[if strict { first } else { last }..])?;
            }
            return unescape(text, Part::Host);
        }
    }
    let Some(end) = text.rfind(']') else {
        return Err("missing ']' in host".to_owned());
    };
    let (address, port) = (&text[1..end], &text[end + 1..]);
    check_port(port)?;
    let address = match address.find("%25") {
        Some(zone) => {
            unescape(&address[..zone], Part::Host)? + &unescape(&address[zone..], Part::Zone)?
        }
        None => unescape(address, Part::Host)?,
    };
    let read = net::address(&address).map_err(|why| format!("invalid host: {why}"))?;
    if read.ip.is_ipv4() {
        return Err("invalid IP-literal".to_owned());
    }
    Ok(format!("[{address}]{port}"))
}

/// Reads a part of a path, in which some letters are written as `%20`.
pub fn unescape_path(text: &str) -> Result<String, String> {
    unescape(text, Part::Path)
}

fn unescape(text: &str, part: Part) -> Result<String, String> {
    let in_host = matches!(part, Part::Host | Part::Zone);
    let bytes = text.as_bytes();
    let (mut out, mut at) = (Vec::with_capacity(bytes.len()), 0);
    while let Some(&byte) = bytes.get(at) {
        if byte != b'%' {
            if in_host && byte.is_ascii() && !part.has(byte) {
                let shown = quote(&char::from(byte).to_string());
                return Err(format!("invalid character {shown} in host name"));
            }
            out.push(if byte == b'+' && part == Part::Query {
                b' '
            } else {
                byte
            });
            at += 1;
            continue;
        }
        let digit = |at: usize| (bytes.get(at)).and_then(|&byte| char::from(byte).to_digit(16));
        let rest = &bytes[at..bytes.len().min(at + 3)];
        let wrong = || {
            let shown = quote(&String::from_utf8_lossy(rest));
            Err(format!("invalid URL escape {shown}"))
        };
        let (Some(high), Some(low)) = (digit(at + 1), digit(at + 2)) else {
            return wrong();
        };
        let value = (high * 16 + low) as u8;
        // A name may hold escaped letters, but none of those that part a URL.
        let refused = match part {
            Part::Host => high < 8 && rest != b"%25",
            Part::Zone => rest != b"%25" && value != b' ' && !Part::Host.has(value),
            _ => false,
        };
        if refused {
            return wrong();
        }
        out.push(value);
        at += 3;
    }
    Ok(crate::base64::to_text(out))
}

fn escape(text: &str, part: Part) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if part.has(byte) {
            out.push(char::from(byte));
        } else if byte == b' ' && part == Part::Query {
            out.push('+');
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_place_is_seen_from_a_page() {
        let page = super::Url::parse("http://a.example:1/b/c%20d/e?f=g#h").unwrap();
        for (place, wanted) in [
            ("https://x.example/y", "https://x.example/y"),
            ("//x.example/y", "http://x.example/y"),
            ("/y?z", "http://a.example:1/y?z"),
            ("y", "http://a.example:1/b/c%20d/y"),
            ("./y/", "http://a.example:1/b/c%20d/y/"),
            ("../y", "http://a.example:1/b/y"),
            ("../../../..", "http://a.example:1/"),
            ("y/..", "http://a.example:1/b/c%20d/"),
            ("?i", "http://a.example:1/b/c%20d/e?i"),
            ("", "http://a.example:1/b/c%20d/e?f=g"),
        ] {
            assert_eq!(page.join(place).unwrap().to_string(), wanted, "{place}");
        }
    }

    use super::Url;

    #[test]
    fn what_opens_a_url_is_not_shown() {
        let of = |login: &str, rest: &str| super::shown(&format!("http://{login}a.example/{rest}"));
        assert_eq!(of("", "b/c"), "http://a.example/b/c");
        assert_eq!(of("", "b?token=c#d"), "http://a.example/b?***");
        assert_eq!(of("me:pw@", "b"), of("me:***@", "b"));
        assert_eq!(of("token@", "b"), "http://a.example/b");
        assert_eq!(of("me:pw%zz@", "b"), super::NO_URL);
    }

    /// Only made here, as no file may hold what looks like a login.
    #[test]
    fn a_login_is_kept_and_written_again() {
        let read = |login: &str| Url::parse(&format!("https://{login}@dns.example/q"));
        let user = |login: &str| read(login).expect("a URL").user;
        let name = |text: &str| Some((text.to_owned(), None));
        let both = |name: &str, password: &str| Some((name.to_owned(), Some(password.to_owned())));
        assert_eq!(user("me"), name("me"));
        assert_eq!(user(""), name(""));
        assert_eq!(user("me:"), both("me", ""));
        assert_eq!(user("me:a:b"), both("me", "a:b"));
        assert_eq!(user("m%40e:a%20b"), both("m@e", "a b"));
        let why = "net/url: invalid userinfo";
        assert!(read("m e").is_err_and(|said| said.ends_with(why)));

        for (login, written) in [("me:a:b", "me:a%3Ab"), ("m%40e:%C3%A9", "m%40e:%C3%A9")] {
            let url = read(login).expect("a URL").to_string();
            assert_eq!(url, format!("https://{written}@dns.example/q"));
        }
    }
}
