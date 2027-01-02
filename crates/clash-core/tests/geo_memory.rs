//! Counts what data files take: once the rules that need them are read, and at the peak of reading them. Built with
//! `--release` the files are as large as real ones, and what opening and looking up take is printed beside it.
//!
//! It is one test in a program of its own, as everything that takes memory at the same time would count as well. What is
//! counted are the bytes that were asked for. A mapped file is none of them, as the system can drop its pages at any time.
#![allow(unsafe_code, reason = "an allocator that counts")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::fs;
use std::hint::black_box;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Instant;

use clash_core::config::raw::Profile;
use clash_core::config::{Config, Surroundings};
use clash_core::geo::{FetchError, Geo, Host, Missing, Request};
use clash_core::rules::{Connection, Looked};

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

/// How many times smaller than real ones the files of a slow build are.
const PART: usize = if cfg!(debug_assertions) { 20 } else { 1 };

/// Numbers without an order that are the same in every run.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mixed = (self.0 ^ self.0 >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let mixed = (mixed ^ mixed >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ mixed >> 31
    }
}

fn number(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn field(out: &mut Vec<u8>, key: u64, content: &[u8]) {
    number(out, key << 3 | 2);
    number(out, content.len() as u64);
    out.extend_from_slice(content);
}

/// A name that is as long as most are, and is in the list with this number.
fn name(list: usize, at: usize) -> String {
    let mixed = Random((list as u64) << 32 | at as u64).next();
    let long = ["shop", "media-cdn", "x", "static"][at % 4];
    format!("{long}{:x}.l{list}.example", mixed >> 40)
}

/// How many entries a list has: two are large, the others are not.
fn entries(list: usize, large: usize, small: usize) -> usize {
    (if list < 2 { large } else { small }) / PART
}

const LISTS: usize = 1200;
const NAMES: (usize, usize) = (110_000, 150);

/// `GeoSite.dat`: the list `cn`, and others called `l1`, `l2` and so on.
fn sites() -> Vec<u8> {
    let mut file = Vec::new();
    for list in 0..LISTS {
        let called = if list == 0 {
            "CN".to_owned()
        } else {
            format!("L{list}")
        };
        let mut content = Vec::new();
        field(&mut content, 1, called.as_bytes());
        for at in 0..entries(list, NAMES.0, NAMES.1) {
            // Most are suffixes, some full names, and a few keywords.
            let kind = [2, 2, 2, 3][at % 4];
            let mut domain = vec![8, kind];
            field(&mut domain, 2, name(list, at).as_bytes());
            field(&mut content, 2, &domain);
        }
        for keyword in 0..2 {
            let mut domain = Vec::new();
            field(
                &mut domain,
                2,
                format!("keyword-{keyword}-{list}").as_bytes(),
            );
            field(&mut content, 2, &domain);
        }
        if list == 0 {
            for pattern in PATTERNS {
                let mut domain = vec![8, 1];
                field(&mut domain, 2, pattern.as_bytes());
                field(&mut content, 2, &domain);
            }
        }
        field(&mut file, 1, &content);
    }
    file
}

/// The few patterns of the list `cn`.
const PATTERNS: [&str; 3] = [
    r"^ad[0-9]+\.x[a-z]{2,8}\.example$",
    r"(^|\.)img-?\d{1,3}\.y\.example$",
    r".+\.(one|two|three)\.example$",
];

const COUNTRIES: usize = 250;
const NETWORKS: usize = 600_000;

fn country(at: usize) -> String {
    match at {
        0 => "CN".to_owned(),
        _ => format!(
            "{}{}",
            (b'A' + (at / 26) as u8) as char,
            (b'A' + (at % 26) as u8) as char
        ),
    }
}

/// Networks that belong to one country or number each: of IPv4, and a fifth of IPv6.
fn networks() -> Vec<(u128, u8, usize)> {
    let mut random = Random(1);
    let owner = |mixed: u64| {
        if mixed.is_multiple_of(10) {
            0
        } else {
            mixed as usize % COUNTRIES
        }
    };
    (0..NETWORKS / PART)
        .map(|at| {
            let (place, mixed) = (random.next(), random.next() >> 8);
            if at % 5 == 4 {
                let place = 0x2000 << 112 | u128::from(place >> 19) << 80;
                (place, 48, owner(mixed))
            } else {
                (u128::from(place as u32 & !0xff), 96 + 24, owner(mixed))
            }
        })
        .collect()
}

/// `GeoIP.dat`: the networks by country.
fn address_lists(networks: &[(u128, u8, usize)]) -> Vec<u8> {
    let mut lists: Vec<_> = (0..COUNTRIES)
        .map(|at| {
            let mut content = Vec::new();
            field(&mut content, 1, country(at).as_bytes());
            content
        })
        .collect();
    for &(place, bits, owner) in networks {
        let mut network = Vec::new();
        if place >> 32 == 0 {
            field(&mut network, 1, &(place as u32).to_be_bytes());
            network.extend([16, bits - 96]);
        } else {
            field(&mut network, 1, &place.to_be_bytes());
            network.extend([16, bits]);
        }
        field(&mut lists[owner], 2, &network);
    }
    let mut file = Vec::new();
    for list in lists {
        field(&mut file, 1, &list);
    }
    file
}

fn text(out: &mut Vec<u8>, text: &str) {
    assert!(text.len() < 29);
    out.push(2 << 5 | text.len() as u8);
    out.extend_from_slice(text.as_bytes());
}

/// A database with one record for each owner.
fn database(
    kind: &str,
    networks: &[(u128, u8, usize)],
    record: impl Fn(&mut Vec<u8>, usize),
) -> Vec<u8> {
    const NONE: u32 = u32::MAX;
    const RECORD: u32 = 1 << 31;
    let mut nodes = vec![[NONE; 2]];
    for &(place, bits, owner) in networks {
        let mut node = 0;
        for bit in 0..bits {
            let side = (place >> (127 - bit) & 1) as usize;
            if bit + 1 == bits {
                nodes[node][side] = RECORD | owner as u32;
            } else if nodes[node][side] == NONE {
                nodes[node][side] = nodes.len() as u32;
                node = nodes.len();
                nodes.push([NONE; 2]);
            } else {
                node = nodes[node][side] as usize;
            }
        }
    }
    let (mut data, mut places) = (Vec::new(), BTreeMap::new());
    for &(.., owner) in networks {
        places.entry(owner).or_insert_with(|| {
            let at = data.len();
            record(&mut data, owner);
            at
        });
    }
    let mut file = Vec::new();
    for side in nodes.iter().flatten() {
        let value = match *side {
            NONE => nodes.len(),
            side if side & RECORD != 0 => nodes.len() + 16 + places[&((side ^ RECORD) as usize)],
            side => side as usize,
        };
        file.extend_from_slice(&(value as u32).to_be_bytes()[1..]);
    }
    file.extend([0; 16]);
    file.extend(data);
    file.extend(b"\xab\xcd\xefMaxMind.com");
    file.push(7 << 5 | 4);
    for (key, value) in [
        ("node_count", nodes.len() as u32),
        ("record_size", 24),
        ("ip_version", 6),
    ] {
        text(&mut file, key);
        file.push(6 << 5 | 4);
        file.extend(value.to_be_bytes());
    }
    text(&mut file, "database_type");
    text(&mut file, kind);
    file
}

/// A web that is not asked, as all files are there.
struct NoWeb;

impl Host for NoWeb {
    fn fetch(&self, _: &Request, _: &mut dyn Write) -> Result<(), FetchError> {
        panic!("nothing is missing");
    }
}

/// What this process holds by itself, and of files, as the system counts it.
fn resident() -> String {
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let lines = status
        .lines()
        .filter(|line| line.starts_with("RssAnon") || line.starts_with("RssFile"));
    lines
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect::<Vec<_>>()
        .join(", ")
}

#[test]
fn data_files_take_no_more_than_the_lists_in_use() {
    let home = std::env::temp_dir().join(format!("clash-core-geo-memory-{}", std::process::id()));
    fs::create_dir_all(&home).unwrap();
    let places: Vec<u128> = {
        let networks = networks();
        // A tree takes far more room for a network than a list does.
        let fewer: Vec<_> = networks.iter().copied().step_by(4).collect();
        let asn = |out: &mut Vec<u8>, owner: usize| {
            out.push(7 << 5 | 2);
            text(out, "autonomous_system_number");
            out.push(6 << 5 | 4);
            out.extend((64_496 + owner as u32).to_be_bytes());
            text(out, "organization");
            text(out, &format!("Example {owner}"));
        };
        let maxmind = |out: &mut Vec<u8>, owner: usize| {
            out.push(7 << 5 | 1);
            text(out, "country");
            out.push(7 << 5 | 1);
            text(out, "iso_code");
            text(out, &country(owner));
        };
        for (file, bytes) in [
            ("GeoSite.dat", sites()),
            ("GeoIP.dat", address_lists(&networks)),
            (
                "Country.mmdb",
                database("GeoLite2-Country", &fewer, maxmind),
            ),
            ("ASN.mmdb", database("GeoLite2-ASN", &fewer, asn)),
        ] {
            println!("{file} has {} bytes", bytes.len());
            fs::write(home.join(file), bytes).unwrap();
        }
        fewer.iter().map(|&(place, ..)| place).collect()
    };
    let names: Vec<Connection> = (0..20_000)
        .map(|at| Connection {
            // Half of them are in the list, below one of its names.
            host: format!("www.{}", name(at % 2 * 7, at / 2 % (NAMES.1 / PART))),
            ..Connection::default()
        })
        .collect();
    let mut random = Random(2);
    let addresses: Vec<Connection> = (0..20_000)
        .map(|at| {
            // Half of them are in a network, and the others anywhere.
            let place = match at % 2 {
                0 => places[random.next() as usize % places.len()] | 1,
                _ => u128::from(random.next() as u32),
            };
            let ip = match u32::try_from(place) {
                Ok(v4) => IpAddr::V4(Ipv4Addr::from_bits(v4)),
                Err(_) => IpAddr::V6(Ipv6Addr::from_bits(place)),
            };
            Connection {
                dst_ip: Some(ip),
                ..Connection::default()
            }
        })
        .collect();

    let mut wrong = Vec::new();
    // What a list in use may take goes by its entries: the names of `cn`, and a tenth of all networks. A database takes the same
    // whatever its size.
    let [count, networks] = [NAMES.0 / PART, NETWORKS / PART];
    let all = [
        (
            "GeoSite.dat",
            // What names a list again takes nothing for it.
            "{rules: ['GEOSITE,cn,DIRECT'], sub-rules: {a: ['GEOSITE,!cn,DIRECT']}}",
            &names,
            [14 * count + 50_000, 50 * count + 260_000],
        ),
        (
            "GeoIP.dat",
            "{geodata-mode: true, rules: ['GEOIP,cn,DIRECT'], sub-rules: {a: ['GEOIP,!cn,DIRECT']}}",
            &addresses,
            [networks * 7 / 5, 3 * networks],
        ),
        (
            "Country.mmdb",
            "rules: ['GEOIP,cn,DIRECT']",
            &addresses,
            [2_000, 4_000],
        ),
        (
            "ASN.mmdb",
            "rules: ['IP-ASN,64496,DIRECT']",
            &addresses,
            [2_000, 4_000],
        ),
    ];
    let modes = [Missing::Fetched, Missing::Later];
    for ((what, profile, asked, [most_held, most_peak]), missing) in all
        .into_iter()
        .flat_map(|case| modes.map(|mode| (case, mode)))
    {
        let read = |profile: &str| {
            let profile = Profile::read(profile.as_bytes()).unwrap();
            let surroundings = Surroundings {
                geo: Geo::in_folder(&home, Arc::new(NoWeb)).when_missing(missing),
                ..Surroundings::default()
            };
            Config::new(profile, &surroundings).unwrap()
        };
        // What a profile takes that asks for no file is not looked at.
        drop(read("rules: ['MATCH,DIRECT']"));
        let before = HELD.load(Relaxed);
        let empty = read("rules: ['MATCH,DIRECT']");
        let usual = HELD.load(Relaxed) - before;
        drop(empty);
        let before = HELD.load(Relaxed) + usual;
        PEAK.store(before, Relaxed);
        let start = Instant::now();
        let config = read(profile);
        let opened = start.elapsed();
        let held = HELD.load(Relaxed) - before;
        let peak = PEAK.load(Relaxed) - before;
        let looked = Looked {
            address: true,
            process: true,
        };
        let mut fits = 0;
        let start = Instant::now();
        for _ in 0..50 / PART {
            for connection in asked {
                fits += usize::from(
                    black_box(config.rules.find(0, connection, looked, &config.lists))
                        .unwrap()
                        .is_some(),
                );
            }
        }
        let each = start.elapsed().as_nanos() as usize / (50 / PART * asked.len());
        println!(
            "{what}, {missing:?}: holds {held} bytes, {peak} at its peak; opened in {opened:?}, {each} ns a lookup, {fits} fit; {}",
            resident()
        );
        assert!(fits > 0, "{what}");
        if held > most_held || peak > most_peak {
            wrong.push(format!(
                "{what}: holds {held} bytes of {most_held}, and {peak} of {most_peak} at its peak"
            ));
        }
    }
    // Profiles that are gone leave nothing behind, whether their files ever came or not.
    for geo in [
        Geo::in_folder(home.join("none"), Arc::new(NoWeb)).when_missing(Missing::Later),
        Geo::unopened(),
    ] {
        let rules = (0..200).map(|at| format!("'GEOSITE,l{at},DIRECT'"));
        let rules = rules.collect::<Vec<_>>().join(", ");
        let read = || {
            let profile = format!("rules: [{rules}, 'GEOIP,cn,DIRECT', 'IP-ASN,1,DIRECT']");
            let profile = Profile::read(profile.as_bytes()).unwrap();
            let surroundings = Surroundings {
                geo: geo.clone(),
                ..Surroundings::default()
            };
            drop(Config::new(profile, &surroundings).unwrap());
        };
        (0..3).for_each(|_| read());
        let before = HELD.load(Relaxed);
        (0..20).for_each(|_| read());
        let more = HELD.load(Relaxed).saturating_sub(before);
        if more > 1_000 {
            wrong.push(format!("profiles that are gone leave {more} bytes"));
        }
    }
    fs::remove_dir_all(&home).unwrap();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
