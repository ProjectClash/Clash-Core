//! What the answers of the reference core cannot show: what depends on the machine, and what mihomo has no answer to.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use clash_core::Error;
use clash_core::config::raw::Profile;
use clash_core::config::{Config, HostValue, Outbound, Surroundings};

fn with(text: &str, surroundings: &Surroundings) -> Result<Config, Error> {
    Config::new(Profile::read(text.as_bytes())?, surroundings)
}

fn read(text: &str) -> Result<Config, Error> {
    with(text, &Surroundings::default())
}

fn addresses(all: &[&str]) -> Surroundings {
    let all = all.iter().map(|ip| ip.parse().expect("an address"));
    Surroundings {
        addresses: Some(all.collect()),
        ..Surroundings::default()
    }
}

#[test]
fn no_ipv6_is_handed_out_without_an_address_of_it() {
    let text = "dns: {fake-ip-range6: '2001:db8::/64'}";
    let is_kept = |surroundings: &Surroundings| {
        let config = with(text, surroundings).expect("a config");
        let (range, tun) = (config.dns.fake_ip_range6, &config.profile.tun.inet6_address);
        assert_eq!(range.is_some(), !tun.is_empty());
        range.is_some()
    };
    assert!(is_kept(&Surroundings::default()));
    assert!(is_kept(&addresses(&["192.0.2.1", "2001:db8::1"])));
    assert!(is_kept(&addresses(&["fd00::1"])));
    for useless in [
        "::1",
        "fe80::1",
        "ff02::1",
        "::",
        "::ffff:192.0.2.1",
        "192.0.2.1",
    ] {
        assert!(!is_kept(&addresses(&[useless])), "{useless}");
    }
    assert!(!is_kept(&addresses(&[])));
}

#[test]
fn lan_stands_for_the_addresses_of_this_machine() {
    let text = "hosts: {me.example: lan}";
    let own = [
        "127.0.0.1",
        "192.0.2.1",
        "169.254.1.1",
        "::1",
        "fe80::1",
        "2001:db8::1",
    ];
    let config = with(text, &addresses(&own)).expect("a config");
    let want: Vec<IpAddr> = ["192.0.2.1", "2001:db8::1"]
        .map(|ip| ip.parse().expect("ip"))
        .into();
    assert_eq!(
        config.hosts.find("me.example"),
        Some(&HostValue::Addresses(want))
    );

    let why = with(text, &addresses(&["::1"]))
        .expect_err("no address")
        .to_string();
    assert_eq!(why, "Clash Core: lan is not a valid value");
}

#[test]
fn hosts_that_never_end_are_refused() {
    // mihomo lets the first two in and then follows them for ever.
    for text in [
        "hosts: {a.example: a.example, b.example: a.example}",
        "hosts: {'*.example': a.example, b.test: c.example}",
    ] {
        let why = read(text).expect_err("a circle").to_string();
        assert!(
            why.ends_with("there is a cycle in domain name mapping"),
            "{why}"
        );
    }
}

#[test]
fn odd_hosts_are_left_out_with_a_warning() {
    let config = read("hosts: {'a..b': 192.0.2.1, ok.example: 192.0.2.2}").expect("a config");
    assert!(config.hosts.find("ok.example").is_some());
    let why = "skip invalid hosts entry: invalid domain \"a..b\": label 2 is empty";
    assert_eq!(config.warnings, [why]);
}

#[test]
fn files_may_lie_in_folders_that_are_named_as_safe() {
    let surroundings = Surroundings {
        home: "/home/core".into(),
        safe_paths: vec!["/shared/lists/".into()],
        ..Surroundings::default()
    };
    let at = |path: &str| {
        let text = format!("rule-providers: {{a: {{type: file, behavior: domain, path: {path}}}}}");
        with(&text, &surroundings)
            .map(|_| ())
            .map_err(|why| why.to_string())
    };
    assert_eq!(at("/shared/lists/a.txt"), Ok(()));
    assert_eq!(at("../../shared/lists/a.txt"), Ok(()));
    let refused = "Clash Core: path is not subpath of home directory or SAFE_PATHS: \
                   /shared/lists-of-others/a.txt \n allowed paths: [/home/core /shared/lists/]";
    assert_eq!(at("/shared/lists-of-others/a.txt"), Err(refused.to_owned()));
}

#[test]
fn tests_run_every_five_minutes_unless_told_otherwise() {
    let config = read(
        "proxy-providers:
  off: {type: inline, health-check: {enable: false, interval: 60}, payload: &p [{name: a, type: direct}]}
  usual: {type: inline, health-check: {enable: true}, payload: *p}
  own: {type: inline, health-check: {enable: true, interval: 60}, payload: *p}
proxy-groups:
- {name: tested, type: url-test, proxies: [DIRECT]}
- {name: other, type: fallback, proxies: [DIRECT], interval: 60, timeout: 100, max-failed-times: 2}
- {name: picked, type: select, proxies: [DIRECT]}
- {name: of-provider, type: url-test, use: [own]}
",
    )
    .expect("a config");
    let provider = |name: &str| config.outbounds.providers[name].health_check.interval;
    assert_eq!(["off", "usual", "own"].map(provider), [0, 300, 60]);
    let group = |name: &str| match &*config.outbounds.by_name[name] {
        Outbound::Group(group) => (group.interval, group.timeout, group.max_failed_times),
        Outbound::Proxy(_) => panic!("{name} is no group"),
    };
    assert_eq!(group("tested"), (300, 5000, 5));
    assert_eq!(group("other"), (60, 100, 2));
    assert_eq!(group("picked"), (0, 5000, 5));
    // The provider tests its proxies itself.
    assert_eq!(group("of-provider"), (0, 5000, 5));
}

/// Long chains have to cost neither the stack nor more time than their length asks for.
#[test]
fn long_chains_are_read_in_time() {
    const LENGTH: usize = 20_000;
    let chain = |line: &dyn Fn(usize) -> String, end: &str| {
        let lines: String = (0..LENGTH).map(|at| line(at) + "\n").collect();
        lines + end
    };
    let texts = [
        "proxy-groups:\n".to_owned()
            + &chain(
                &|at| format!("- {{name: g{at}, type: select, proxies: [g{}]}}", at + 1),
                &format!("- {{name: g{LENGTH}, type: select, proxies: [DIRECT]}}"),
            ),
        "sub-rules:\n".to_owned()
            + &chain(
                &|at| format!("  s{at}: ['SUB-RULE,(NETWORK,tcp),s{}']", at + 1),
                &format!("  s{LENGTH}: ['MATCH,DIRECT']"),
            ),
        "hosts:\n".to_owned()
            + &chain(
                &|at| format!("  h{at}.example: 192.0.2.1"),
                "  end.example: h0.example",
            ),
        "proxies:\n".to_owned()
            + &chain(
                &|at| {
                    let next = at + 1;
                    format!(
                        "- {{name: p{at}, type: socks5, server: a.example, port: 1, dialer-proxy: p{next}}}"
                    )
                },
                &format!("- {{name: p{LENGTH}, type: direct}}"),
            ),
    ];
    for text in texts {
        let start = Instant::now();
        let name = text.split(':').next().unwrap_or_default();
        read(&text).unwrap_or_else(|why| panic!("{name}: {why}"));
        let took = start.elapsed();
        assert!(took < Duration::from_secs(5), "{name} took {took:?}");
    }
}
