//! Counts what a large profile takes: once it is read, and at its peak while it is read.
//!
//! It is one test in a program of its own, as everything that takes memory at the same time would count as well. What is
//! counted are the bytes that were asked for, which are the same on every system and in every run.
#![allow(unsafe_code, reason = "an allocator that counts")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::fmt::Write;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use clash_core::config::raw::Profile;
use clash_core::config::{Config, Surroundings};
use clash_core::geo::Geo;
use clash_core::rules::{Behavior, Connection, Lists, Looked, Rule, RuleList, RuleSet};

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

/// Compares what a step takes with the limits for what it leaves behind and for the most it has at a time, both beyond
/// what was held before it.
fn limited<T>(
    wrong: &mut Vec<String>,
    what: &str,
    [held, peak]: [usize; 2],
    step: impl FnOnce() -> T,
) -> T {
    let before = HELD.load(Relaxed);
    PEAK.store(before, Relaxed);
    let made = step();
    let now = HELD.load(Relaxed).saturating_sub(before);
    let most = PEAK.load(Relaxed) - before;
    println!("{what}: holds {now} bytes, and {most} at its peak");
    if now > held || most > peak {
        wrong.push(format!(
            "{what}: holds {now} bytes of {held}, and {most} of {peak} at its peak"
        ));
    }
    made
}

/// The names, networks and rules of the large profile of `bench/`.
fn names() -> Vec<String> {
    let start = |number: usize| ["+.", "", "*."][number % 3];
    (0..100_000)
        .map(|number| format!("{}n{number}.example.net", start(number)))
        .collect()
}

fn networks() -> Vec<String> {
    (0..20_000)
        .map(|number| format!("2001:db8:{number:x}::/48"))
        .collect()
}

fn rules() -> Vec<String> {
    let line = |number: usize| {
        let [high, low] = [number / 256, number % 256];
        match number % 20 {
            0 => format!("DOMAIN-KEYWORD,keyword{number},REJECT"),
            1..=5 => format!("DOMAIN,d{number}.example.org,REJECT"),
            6..=14 => format!("DOMAIN-SUFFIX,s{number}.example.org,REJECT"),
            _ => format!("IP-CIDR,198.18.{high}.{low}/32,REJECT"),
        }
    };
    let sets = ["RULE-SET,names,REJECT", "RULE-SET,nets,REJECT"].map(str::to_owned);
    sets.into_iter()
        .chain((0..20_000).map(line))
        .chain(["MATCH,DIRECT".to_owned()])
        .collect()
}

fn profile() -> String {
    let mut text = "mixed-port: 7890\nrule-providers:\n".to_owned();
    for (name, behavior, entries) in [("names", "domain", names()), ("nets", "ipcidr", networks())]
    {
        writeln!(
            text,
            "  {name}:\n    type: inline\n    behavior: {behavior}\n    payload:"
        )
        .unwrap();
        for entry in entries {
            writeln!(text, "    - '{entry}'").unwrap();
        }
    }
    text += "rules:\n";
    for rule in rules() {
        writeln!(text, "- {rule}").unwrap();
    }
    text
}

fn set(entries: &[String], behavior: Behavior) -> RuleSet {
    let entries = entries.iter().map(String::as_str);
    RuleSet::from_entries(entries, behavior, &Geo::default(), &mut |why| {
        panic!("{why}")
    })
}

const LOOKED: Looked = Looked {
    address: true,
    process: true,
};

/// The number of the rule that matches.
fn place(rules: &RuleList, lists: &Lists, host: &str, ip: &str) -> Option<usize> {
    let connection = Connection {
        host: host.to_owned(),
        dst_ip: Some(ip.parse().unwrap()),
        ..Connection::default()
    };
    let found = rules.find(0, &connection, LOOKED, lists);
    found.ok()?.map(|(place, _)| place)
}

/// What is kept of the fields of a profile as they are written is not a matter of the rules, and no step here is without
/// it that reads a whole profile: 12.1 MB, and 27.6 MB while the YAML is read.
#[test]
fn a_large_profile_holds_little_more_than_its_rules_need() {
    let wrong = &mut Vec::new();

    // 344,000 bytes that differ, and 3 bits for each of them that say where they belong. The rest finds them.
    let lines = names();
    let names = limited(wrong, "the names", [525_000, 4_000_000], || {
        set(&lines, Behavior::Domain)
    });
    // 353,000 bytes of text, 40 for each rule, and a table of 262,000.
    let lines = rules();
    let list = limited(wrong, "the rules", [1_425_000, 3_300_000], || {
        let rules = lines.iter().map(|line| Rule::parse(line, &Geo::default()));
        RuleList::new(rules.collect::<Result<_, _>>().unwrap())
    });
    drop((names, list, lines));

    let text = profile();
    let read = || Profile::read(text.as_bytes()).unwrap();
    let make = |profile| Config::new(profile, &Surroundings::default()).unwrap();
    let whole = limited(wrong, "the profile", [14_200_000, 28_000_000], || {
        make(read())
    });
    drop(whole);
    let fields = read();
    let what = "what is made of its fields";
    let config = limited(wrong, what, [2_000_000, 8_400_000], || make(fields));
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));

    // All of it is there.
    let find = |host, ip| place(&config.rules, &config.lists, host, ip);
    for (host, ip, place) in [
        ("x.n99999.example.net", "192.0.2.1", 0),
        ("n99998.example.net", "192.0.2.1", 20_002),
        ("x.n99998.example.net", "192.0.2.1", 0),
        ("", "2001:db8:4e1f::1", 1),
        ("", "2001:db8:4e20::1", 20_002),
        ("x.keyword19980.example", "192.0.2.1", 19_982),
        ("d19985.example.org", "192.0.2.1", 19_987),
        ("x.s19994.example.org", "192.0.2.1", 19_996),
        ("", "198.18.78.31", 20_001),
        ("", "198.18.78.32", 20_002),
    ] {
        assert_eq!(find(host, ip), Some(place), "{host} {ip}");
    }
}
