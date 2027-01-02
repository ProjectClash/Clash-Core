//! Counts what a profile takes while the core makes its own form of it, and once it has.
//!
//! It is one test in a program of its own, as everything that takes memory at the same time would count as well. What is
//! counted are the bytes that were asked for, which are the same on every system and in every run.
#![allow(unsafe_code, reason = "an allocator that counts")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::mem::{replace, size_of};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use clash_core::config::raw::Profile;
use clash_core::config::{Config, Surroundings, Value};
use clash_core::geo::{FetchError, Geo, Host, Request};
use clash_core::rules::Rule;

struct Counting;

static HELD: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: the allocator of the system does all of it, and is given what came in. What grows is taken anew and copied, so for
// that time both places count.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let held = HELD.fetch_add(layout.size(), Relaxed) + layout.size();
        PEAK.fetch_max(held, Relaxed);
        // SAFETY: the caller keeps the promises of this function, which are the same.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        HELD.fetch_sub(layout.size(), Relaxed);
        // SAFETY: as above, and all memory is from there.
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

fn read(text: &str) -> Profile {
    Profile::read(text.as_bytes()).unwrap()
}

fn make(profile: Profile) -> Config {
    let config = Config::new(profile, &Surroundings::default()).unwrap();
    assert_eq!(config.warnings, [""; 0]);
    config
}

/// What is held of the fields as they were written, once the core has read a profile.
fn left_of(text: &str) -> usize {
    let mut config = make(read(text));
    let other = Profile::default();
    let before = HELD.load(Relaxed);
    drop(replace(&mut config.profile, other));
    before - HELD.load(Relaxed)
}

/// More than the core holds for a profile that says nothing.
const SMALL: usize = 32 << 10;

/// Each field that the core makes a form of its own of. Some are not even read, as something else is missing.
const FIELDS: &[&str] = &[
    "authentication: ['a:b']",
    "listeners: [{name: a, type: mixed, port: 1}]",
    "proxies: [{name: a, type: direct}]",
    "proxy-groups: [{name: g, type: select, proxies: [DIRECT]}]",
    "proxy-providers: {a: {type: inline, payload: [{name: a, type: direct}]}}",
    "rule-providers: {a: {type: inline, behavior: domain, payload: [a.example]}}",
    "rules: ['DOMAIN,a.example,DIRECT']",
    "sub-rules: {a: ['DOMAIN,a.example,DIRECT']}",
    "hosts: {a.example: 192.0.2.1}",
    "global-ua: one that is longer than the usual one",
    "dns: {nameserver: ['tls://192.0.2.1', 'tls://192.0.2.2', 'tls://192.0.2.3']}",
    "dns: {fallback: [192.0.2.1], fallback-filter: {geoip: false}}",
    "dns: {default-nameserver: ['tls://192.0.2.1', 'tls://192.0.2.2', 'tls://192.0.2.3', 'tls://192.0.2.4', 192.0.2.5]}",
    "dns: {nameserver-policy: {a.example: 192.0.2.1}}",
    "dns: {proxy-server-nameserver: [192.0.2.1]}",
    "dns: {proxy-server-nameserver: [192.0.2.1], proxy-server-nameserver-policy: {a.example: 192.0.2.1}}",
    "dns: {direct-nameserver: [192.0.2.1]}",
    "dns: {fake-ip-range: 198.18.0.1/15}",
    "dns: {fake-ip-range6: '2001:db8::/32'}",
    "dns: {enhanced-mode: fake-ip, fake-ip-filter: [a.example, b.example, c.example, d.example]}",
    "dns: {fallback-filter: {geoip-code: CNN}}",
    "dns: {fallback-filter: {ipcidr: [192.0.2.0/24]}}",
    "dns: {fallback-filter: {domain: [a.example]}}",
    "dns: {fallback-filter: {geosite: [a]}}",
    "sniffer: {sniffing: [tls]}",
    "sniffer: {port-whitelist: ['443']}",
    "sniffer: {sniff: {TLS: {ports: ['443']}}}",
    "sniffer: {force-domain: [a.example]}",
    "sniffer: {skip-domain: [a.example]}",
    "sniffer: {skip-src-address: [192.0.2.0/24]}",
    "sniffer: {skip-dst-address: [192.0.2.0/24]}",
];

/// What has no form of its own, with other values than the usual ones.
const KEPT: &str = "{mixed-port: 1, mode: direct, tunnels: ['tcp,127.0.0.1:1,192.0.2.1:2'], tls: {custom-certifactes: [a]},
    lan-allowed-ips: [192.0.2.0/24], skip-auth-prefixes: [192.0.2.0/24],
    dns: {enable: true, listen: '127.0.0.1:1', ipv6: true, use-hosts: false, enhanced-mode: normal, fake-ip-ttl: 2,
        fallback-filter: {geoip: false}},
    sniffer: {enable: true, override-destination: false, force-dns-mapping: false, parse-pure-ip: false}}";

/// How much is written in each part of the large profile.
const PART: usize = 1 << 19;
/// In how many pieces, if a part has several.
const PIECES: usize = 16;

/// The parts of a profile in the order in which the core makes its own form of them. Behind those that can ask for a data
/// file stands what does, at their end.
///
/// What makes a part large is in no form that the core makes of it: a field of no meaning, or one more word behind a rule.
fn parts() -> Vec<(String, &'static str)> {
    let note = "x".repeat(PART);
    let word = "x".repeat(PART / PIECES);
    let maps = |key: &str, name: &str, more: &str| {
        let map = |at| format!("- {{name: {name}{at}, note: {word}, {more}}}\n");
        format!("{key}:\n{}", (0..PIECES).map(map).collect::<String>())
    };
    let set = |name: &str| {
        format!("  {name}:\n    type: inline\n    behavior: classical\n    note: {note}\n")
    };
    let lines = format!("  - 'DOMAIN,a.example,DIRECT,{word}'\n").repeat(PIECES);
    // An address is a value with 39 letters, and the core makes 17 bytes of it.
    let addresses = (0..PART / (39 + size_of::<Value>()))
        .map(|at| format!("  - '2001:0db8:0000:0000:0000:0000:0000:{at:04x}'\n"))
        .collect::<String>();
    vec![
        (maps("proxies", "p", "type: direct"), ""),
        (
            maps("proxy-groups", "g", "type: select, proxies: [DIRECT]"),
            "",
        ),
        (
            format!(
                "proxy-providers:\n  a: {{type: inline, payload: [{{name: a, type: direct}}], note: {note}}}\n"
            ),
            "",
        ),
        (maps("listeners", "l", "type: mixed, port: 1"), ""),
        (
            format!("rule-providers:\n{}", set("one")),
            "    payload: ['GEOSITE,a']\n",
        ),
        (set("two"), "    payload: ['GEOSITE,a']\n"),
        (
            format!("sub-rules:\n  one:\n{lines}"),
            "  - GEOSITE,a,DIRECT\n",
        ),
        (format!("  two:\n{lines}"), "  - GEOSITE,a,DIRECT\n"),
        (format!("rules:\n{lines}"), "  - GEOSITE,a,DIRECT\n"),
        (format!("hosts:\n  a.example:\n{addresses}"), ""),
        (
            format!("dns:\n  fallback-filter: {{domain: [{note}]}}\n"),
            "  nameserver-policy: {'geosite:a': 192.0.2.1}\n",
        ),
        (
            "sniffer:\n  enable: true\n".to_owned(),
            "  force-domain: ['geosite:a']\n",
        ),
    ]
}

/// Has no file for anybody, and notes what is held when it is asked for one.
struct Web(AtomicUsize);

impl Host for Web {
    fn fetch(&self, _: &Request, _: &mut dyn std::io::Write) -> Result<(), FetchError> {
        self.0.store(HELD.load(Relaxed), Relaxed);
        Err(FetchError::NoAnswer("nobody is there".to_owned()))
    }
}

/// What is held at the end of a part of the large profile, beyond what was there before the profile was read.
fn held_at(part: usize) -> usize {
    let text: String = (parts().iter().enumerate())
        .flat_map(|(at, (text, asks))| [text.clone(), asks.repeat(usize::from(at == part))])
        .collect();
    let folder = concat!(env!("CARGO_TARGET_TMPDIR"), "/profile_memory");
    std::fs::create_dir_all(folder).unwrap();
    let web = Arc::new(Web(AtomicUsize::new(0)));
    let surroundings = Surroundings {
        geo: Geo::in_folder(folder, Arc::clone(&web) as Arc<dyn Host>),
        ..Surroundings::default()
    };
    let before = HELD.load(Relaxed);
    let _ = Config::new(read(&text), &surroundings);
    let held = web.0.load(Relaxed);
    assert!(held > 0, "part {part} does not ask for a file");
    held - before
}

#[test]
fn the_fields_go_when_the_core_has_its_own_form_of_them() {
    // Nothing stays of a field that an empty profile does not have as well.
    let least = left_of("{}");
    for text in FIELDS {
        assert_eq!(left_of(text), least, "{text}");
    }
    for file in ["geoip", "mmdb", "asn", "geosite"] {
        let text = format!(
            "geox-url: {{{file}: 'https://example.com/{}'}}",
            "x".repeat(1000)
        );
        assert_eq!(left_of(&text), least, "{file}");
    }
    let kept = make(read(KEPT)).profile;
    let mut all = read(KEPT);
    (all.global_ua, all.geox_url) = (kept.global_ua.clone(), kept.geox_url.clone());
    all.dns.nameserver.clear();
    all.dns.default_nameserver.clear();
    all.dns.fake_ip_filter.clear();
    all.dns.fake_ip_range.clear();
    all.dns.fallback_filter.geoip_code.clear();
    assert_eq!(kept, all);

    // At the end of a part, that one is there and those behind it. What was made of the others is less than half a part.
    let mut wrong = Vec::new();
    for (at, (text, asks)) in parts().iter().enumerate() {
        if !asks.is_empty() {
            let (held, limit) = (held_at(at), (11 - at) * PART + PART / 2);
            let name = text.split(':').next().unwrap_or_default().trim();
            println!("at the end of part {at}, {name}: {held} bytes of {limit}");
            if held > limit {
                wrong.push(format!("part {at}, {name}: {held} bytes of {limit}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));

    // A rule has its name. Until all rules are there, each has the name of its target for itself, which is 24 bytes with the two
    // counts, and the list of them has room for the next power of two. That it is copied as it grows counts for less, as only
    // half of them are there when it last does.
    const COUNT: usize = 8_000;
    let name = |at: usize| format!("{at:0200}.example");
    let line = |at| format!("- DOMAIN,{},DIRECT\n", name(at));
    let text = format!("rules:\n{}", (0..COUNT).map(line).collect::<String>());
    let before = HELD.load(Relaxed);
    let fields = read(&text);
    let written = HELD.load(Relaxed);
    PEAK.store(written, Relaxed);
    let config = make(fields);
    let (held, most) = (HELD.load(Relaxed) - before, PEAK.load(Relaxed) - written);
    // A table finds them, with 8 bytes for each place. Two thirds of it are taken at most, and its size is a power of two.
    let table = (COUNT * 3 / 2 + 1).next_power_of_two() * 8;
    let limit = COUNT * (size_of::<Rule>() + name(0).len()) + table + SMALL;
    println!("the rules: {held} bytes of {limit}");
    assert!(held <= limit, "{held} bytes are held, {limit} at most");
    let room = COUNT.next_power_of_two() * size_of::<Rule>();
    let limit = room + COUNT * (name(0).len() + 24) + SMALL;
    println!("the most on the way to them: {most} bytes of {limit}");
    assert!(
        most <= limit,
        "{most} bytes more on the way, {limit} at most"
    );
    drop(config);
}
