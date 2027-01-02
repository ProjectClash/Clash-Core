//! Addresses as Go's `net` and `netip` read them, and refuse them: apps show the words. And the network that is in use.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Waker};

use crate::rules::text::quote;
use crate::socket::{Real, System};

#[cfg(test)]
mod tests;

/// An address, which for IPv6 may name the interface it belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub ip: IpAddr,
    pub zone: Option<Box<str>>,
}

/// Reads an address as `netip.ParseAddr`.
pub fn address(text: &str) -> Result<Address, String> {
    let read = match text.bytes().find(|byte| b".:%".contains(byte)) {
        Some(b'.') => v4(text).map(|ip| (IpAddr::V4(ip.into()), None)),
        Some(b':') => match text.split_once('%') {
            Some((_, "")) => Err(("zone must be a non-empty string", "")),
            Some((ip, zone)) => v6(ip).map(|ip| (IpAddr::V6(ip.into()), Some(zone.into()))),
            None => v6(text).map(|ip| (IpAddr::V6(ip.into()), None)),
        },
        Some(_) => Err(("missing IPv6 address", "")),
        None => Err(("unable to parse IP", "")),
    };
    read.map(|(ip, zone)| Address { ip, zone })
        .map_err(|(why, at)| {
            let text = quote(text);
            match at {
                "" => format!("ParseAddr({text}): {why}"),
                _ => format!("ParseAddr({text}): {why} (at {})", quote(at)),
            }
        })
}

/// What is wrong, and from where on.
type Wrong<'a> = (&'static str, &'a str);

fn v4(text: &str) -> Result<[u8; 4], Wrong<'_>> {
    let (mut fields, mut field) = ([0; 4], 0);
    let (mut value, mut digits) = (0_u16, 0);
    for (at, byte) in text.bytes().enumerate() {
        match byte {
            b'0'..=b'9' => {
                if digits == 1 && value == 0 {
                    return Err(("IPv4 field has octet with leading zero", ""));
                }
                value = value * 10 + u16::from(byte - b'0');
                digits += 1;
                if value > 255 {
                    return Err(("IPv4 field has value >255", ""));
                }
            }
            b'.' => {
                if digits == 0 || at == text.len() - 1 {
                    return Err(("IPv4 field must have at least one digit", &text[at..]));
                }
                if field == 3 {
                    return Err(("IPv4 address too long", ""));
                }
                fields[field] = value as u8;
                field += 1;
                (value, digits) = (0, 0);
            }
            _ => return Err(("unexpected character", &text[at..])),
        }
    }
    if field < 3 {
        return Err(("IPv4 address too short", ""));
    }
    fields[3] = value as u8;
    Ok(fields)
}

fn v6(text: &str) -> Result<[u16; 8], Wrong<'_>> {
    let mut rest = text;
    let mut groups = Vec::with_capacity(8);
    // Before which group `::` stands.
    let mut gap = None;
    if let Some(after) = rest.strip_prefix("::") {
        gap = Some(0);
        rest = after;
    }
    while !rest.is_empty() && groups.len() < 8 {
        let length = rest.bytes().take_while(u8::is_ascii_hexdigit).count();
        if length > 4 {
            return Err(("each group must have 4 or less digits", rest));
        }
        if length == 0 {
            return Err((
                "each colon-separated field must have at least one digit",
                rest,
            ));
        }
        if rest[length..].starts_with('.') {
            if gap.is_none() && groups.len() != 6 {
                let why = "embedded IPv4 address must replace the final 2 fields of the address";
                return Err((why, rest));
            }
            if groups.len() > 6 {
                let why = "too many hex fields to fit an embedded IPv4 at the end of the address";
                return Err((why, rest));
            }
            let [a, b, c, d] = v4(rest)?;
            groups.extend([u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d])]);
            rest = "";
            break;
        }
        groups.push(u16::from_str_radix(&rest[..length], 16).unwrap_or_default());
        rest = &rest[length..];
        if rest.is_empty() {
            break;
        }
        match rest.strip_prefix(':') {
            None => return Err(("unexpected character, want colon", rest)),
            Some("") => return Err(("colon must be followed by more characters", rest)),
            Some(after) => rest = after,
        }
        if let Some(after) = rest.strip_prefix(':') {
            if gap.is_some() {
                return Err(("multiple :: in address", rest));
            }
            gap = Some(groups.len());
            rest = after;
        }
    }
    if !rest.is_empty() {
        return Err(("trailing garbage after address", rest));
    }
    match gap {
        None if groups.len() < 8 => return Err(("address string too short", "")),
        Some(_) if groups.len() == 8 => {
            return Err(("the :: must expand to at least one field of zeros", ""));
        }
        Some(at) => {
            let zeros = 8 - groups.len();
            groups.splice(at..at, std::iter::repeat_n(0, zeros));
        }
        None => {}
    }
    let mut all = [0; 8];
    all.copy_from_slice(&groups);
    Ok(all)
}

/// Reads a network as `netip.ParsePrefix`. The address keeps the bits behind the prefix.
pub fn prefix(text: &str) -> Result<(IpAddr, u8), String> {
    let wrong = |why: String| format!("netip.ParsePrefix({}): {why}", quote(text));
    let Some((ip, bits)) = text.rsplit_once('/') else {
        return Err(wrong("no '/'".to_owned()));
    };
    let ip = address(ip).map_err(wrong)?;
    if ip.zone.is_some() {
        return Err(wrong("IPv6 zones cannot be present in a prefix".to_owned()));
    }
    let digits = bits.bytes().all(|b| b.is_ascii_digit());
    let bad = || wrong(format!("bad bits after slash: {}", quote(bits)));
    if bits.is_empty() || !digits || (bits.len() > 1 && bits.starts_with('0')) {
        return Err(bad());
    }
    let width = if ip.ip.is_ipv4() { 32 } else { 128 };
    match bits.parse::<i64>() {
        Err(_) => Err(bad()),
        Ok(bits) if bits > width => Err(wrong("prefix length out of range".to_owned())),
        Ok(bits) => Ok((ip.ip, bits as u8)),
    }
}

/// Parts `host:port` as `net.SplitHostPort`.
pub fn split_host_port(text: &str) -> Result<(&str, &str), String> {
    let wrong = |why: &str| Err(format!("address {text}: {why}"));
    let Some(colon) = text.rfind(':') else {
        return wrong("missing port in address");
    };
    // Where to look for brackets that do not belong there.
    let (host, open, close);
    if text.starts_with('[') {
        let Some(end) = text.find(']') else {
            return wrong("missing ']' in address");
        };
        match end + 1 {
            after if after == text.len() => return wrong("missing port in address"),
            after if after == colon => {}
            after if text[after..].starts_with(':') => return wrong("too many colons in address"),
            _ => return wrong("missing port in address"),
        }
        (host, open, close) = (&text[1..end], 1, end + 1);
    } else {
        host = &text[..colon];
        if host.contains(':') {
            return wrong("too many colons in address");
        }
        (open, close) = (0, 0);
    }
    if text[open..].contains('[') {
        return wrong("unexpected '[' in address");
    }
    if text[close..].contains(']') {
        return wrong("unexpected ']' in address");
    }
    Ok((host, &text[colon + 1..]))
}

/// The IPv4 address or network everything starts from.
pub const ANY_V4: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
/// The same for IPv6.
pub const ANY_V6: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);

/// Whether an address only counts nearby: on this machine, or behind one interface.
pub fn is_near(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [first, ..] = ip.octets();
            // All of 0.0.0.0/8 is "this network", and 255.255.255.255 is everyone on it.
            ip.is_loopback()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_broadcast()
                || first == 0
        }
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unicast_link_local()
                || ip.is_multicast()
                || ip.is_unspecified()
        }
    }
}

/// Whether an address is one of the internet, and not of a network of someone's own, which another tunnel may lead to.
pub fn is_public(ip: IpAddr) -> bool {
    let is_own = match ip.to_canonical() {
        IpAddr::V4(ip) => ip.is_private() || matches!(ip.octets(), [100, 64..=127, ..]),
        IpAddr::V6(ip) => ip.is_unique_local(),
    };
    !is_own && !is_near(ip)
}

/// What the app says about the network in use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Way {
    /// The name of the interface.
    pub interface: String,
    /// Whether it leads to addresses of IPv4.
    pub has_v4: bool,
    /// Whether it leads to addresses of IPv6.
    pub has_v6: bool,
    pub cost: Cost,
}

/// What a network costs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cost {
    /// It is paid for by what goes through it, such as cellular.
    pub is_expensive: bool,
    /// Its user wants little to go through it.
    pub is_constrained: bool,
}

/// What a core knows of the network outside. Each core has its own, so that none hears what was meant for an earlier one.
#[derive(Debug)]
pub struct Outside {
    /// Whether the core runs in an extension that serves the tunnel of a device.
    pub is_extension: bool,
    /// The addresses of the tunnel that this core serves. What starts there goes back into it.
    own: Box<[IpAddr]>,
    pub system: Arc<dyn System>,
    /// Which kinds of addresses the interface in use leads to: [`V4`] and [`V6`]. Looked at for each packet.
    kinds: AtomicU8,
    now: Mutex<Now>,
}

const V4: u8 = 1;
const V6: u8 = 2;

#[derive(Debug, Default)]
struct Now {
    way: Option<Way>,
    /// The interface that was in use last. It stays when there is none for a while.
    last: Option<Arc<str>>,
    /// The connections that are open, or being opened.
    lines: HashMap<u64, Entry>,
    next: u64,
}

#[derive(Debug)]
struct Entry {
    /// The interface it goes over. None if none was in use when it was opened, so that only the system knows.
    over: Option<Arc<str>>,
    end: Arc<End>,
}

/// Tells whether a connection would take the same way again.
type Holds = Box<dyn Fn() -> bool + Send>;

/// How a connection learns that its interface is gone.
#[derive(Default)]
struct End {
    is_over: AtomicBool,
    /// Who waits to read, and who to write.
    waiting: Mutex<[Option<Waker>; 2]>,
    holds: Mutex<Option<Holds>>,
}

impl std::fmt::Debug for End {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("End").field(&self.is_over).finish()
    }
}

/// Which half of a connection waits.
#[derive(Clone, Copy, Debug)]
pub enum Side {
    Read,
    Write,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Outside {
    /// Begins without any network. `own` are the addresses of the tunnel that the core serves, if it serves one.
    #[allow(dead_code, reason = "whoever starts a core makes one")]
    pub fn new(is_extension: bool, own: &[IpAddr]) -> Self {
        Self::with(is_extension, own, Arc::new(Real))
    }

    /// The same with another system to ask.
    pub fn with(is_extension: bool, own: &[IpAddr], system: Arc<dyn System>) -> Self {
        Self {
            is_extension,
            own: own.iter().map(IpAddr::to_canonical).collect(),
            system,
            kinds: AtomicU8::new(0),
            now: Mutex::default(),
        }
    }

    /// Takes what the app says: the network in use, or none if there is none. The last call counts. If the interface is
    /// another one than before, ends the connections over the old one and returns true. Then names have to be asked for
    /// anew. Nothing ends if something else about the same interface changed, or if it was only gone for a while.
    #[allow(dead_code, reason = "the app calls it through the core")]
    pub fn change(&self, way: Option<Way>) -> bool {
        let way = way.filter(|way| !way.interface.is_empty());
        let mut now = lock(&self.now);
        let kinds = way.as_ref().map_or(0, |way| {
            (u8::from(way.has_v4) * V4) | (u8::from(way.has_v6) * V6)
        });
        self.kinds.store(kinds, Ordering::Release);
        now.way = way;
        let Some(way) = &now.way else { return false };
        let is_same = now.last.as_deref() == Some(&*way.interface);
        let new: Arc<str> = match &now.last {
            Some(last) if is_same => Arc::clone(last),
            _ => way.interface.as_str().into(),
        };
        let old = now.last.replace(Arc::clone(&new)).filter(|_| !is_same);
        let mut over = Vec::new();
        now.lines.retain(|_, line| {
            let stays = match (&line.over, &old) {
                (Some(own), Some(old)) => own != old,
                (Some(_), None) => true,
                // Only the system knows, whichever interface it is now.
                (None, _) => match line.end.holds() {
                    Some(holds) => {
                        line.over = Some(Arc::clone(&new));
                        holds
                    }
                    // It is still being opened.
                    None => old.is_none(),
                },
            };
            if !stays {
                over.push(Arc::clone(&line.end));
            }
            stays
        });
        drop(now);
        for end in over {
            end.end();
        }
        old.is_some()
    }

    /// The network in use, as the app said last.
    pub fn way(&self) -> Option<Way> {
        lock(&self.now).way.clone()
    }

    /// Whether an interface is in use that leads to addresses of this kind.
    pub fn leads_to(&self, ip: IpAddr) -> bool {
        let kind = if ip.to_canonical().is_ipv4() { V4 } else { V6 };
        self.kinds.load(Ordering::Acquire) & kind != 0
    }

    /// Whether this core serves a tunnel that it knows the addresses of.
    pub fn has_tunnel(&self) -> bool {
        !self.own.is_empty()
    }

    /// Whether an address is one of the own tunnel.
    pub fn is_own(&self, ip: IpAddr) -> bool {
        self.own.contains(&ip.to_canonical())
    }

    /// Notes a connection that is about to be opened, over the interface that it is bound to, if it is bound to one. Gives
    /// the network in use at this moment, too.
    pub fn open(self: &Arc<Self>, bound_to: &str) -> (Option<Way>, Line) {
        let mut now = lock(&self.now);
        let over = match (bound_to, &now.way) {
            ("", Some(_)) => now.last.clone(),
            ("", None) => None,
            (name, _) => Some(name.into()),
        };
        let (number, end) = (now.next, Arc::new(End::default()));
        now.next += 1;
        let entry = Entry {
            over,
            end: Arc::clone(&end),
        };
        now.lines.insert(number, entry);
        let line = Line {
            outside: Arc::clone(self),
            number,
            end,
        };
        (now.way.clone(), line)
    }

    /// How many connections are noted.
    #[cfg(test)]
    pub fn count(&self) -> usize {
        lock(&self.now).lines.len()
    }
}

/// A connection that ends when another interface takes over from its own.
#[derive(Debug)]
pub struct Line {
    outside: Arc<Outside>,
    number: u64,
    end: Arc<End>,
}

impl Line {
    /// Fails once the connection is over.
    pub fn check(&self) -> io::Result<()> {
        if self.end.is_over.load(Ordering::Acquire) {
            let why = "the network changed";
            return Err(io::Error::new(io::ErrorKind::ConnectionAborted, why));
        }
        Ok(())
    }

    /// The same, and if it is not over yet, wakes whoever waits once it is.
    pub fn wait(&self, side: Side, cx: &mut Context<'_>) -> io::Result<()> {
        {
            let mut waiting = lock(&self.end.waiting);
            match &mut waiting[side as usize] {
                Some(waker) => waker.clone_from(cx.waker()),
                none => *none = Some(cx.waker().clone()),
            }
        }
        // It may have ended before someone waited.
        self.check()
    }

    /// Says how to find out whether the connection would take the same way again. That is asked if nobody knew its interface
    /// when it was opened. Without this it ends with the next interface that is another one.
    pub fn ask_later(&self, holds: impl Fn() -> bool + Send + 'static) {
        *lock(&self.end.holds) = Some(Box::new(holds));
        // An interface may have come while the connection was being opened.
        let mut now = lock(&self.outside.now);
        let now = &mut *now;
        let (Some(_), Some(last), Some(entry)) =
            (&now.way, &now.last, now.lines.get_mut(&self.number))
        else {
            return;
        };
        if entry.over.is_none() {
            entry.over = Some(Arc::clone(last));
            if entry.end.holds() == Some(false) {
                now.lines.remove(&self.number);
                self.end.end();
            }
        }
    }
}

impl Drop for Line {
    fn drop(&mut self) {
        let entry = lock(&self.outside.now).lines.remove(&self.number);
        drop(entry);
    }
}

impl End {
    /// None if nobody said yet how to find out.
    fn holds(&self) -> Option<bool> {
        lock(&self.holds).as_ref().map(|holds| holds())
    }

    fn end(&self) {
        self.is_over.store(true, Ordering::Release);
        let waiting = std::mem::take(&mut *lock(&self.waiting));
        waiting.into_iter().flatten().for_each(Waker::wake);
    }
}
