//! Groups at work: which member a connection goes through, and when members are tested.

use std::collections::BTreeSet;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::time::Duration;

use clash_core::config::raw::Profile;
use clash_core::config::{Config, Surroundings};
use clash_core::{Core, Speaks};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::{JoinSet, LocalSet};
use tokio::time::{sleep, timeout};

fn config(profile: &str) -> Result<Config, clash_core::Error> {
    let profile = Profile::read(profile.as_bytes()).expect("a profile");
    Config::new(profile, &Surroundings::default())
}

async fn start(more: &str) -> (Core, SocketAddr) {
    loop {
        let any = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("a port");
        let port = any.local_addr().expect("an address").port();
        drop(any);
        let config = config(&format!("mixed-port: {port}\n{more}")).expect("a config");
        let core = Core::new(config).expect("a core");
        core.open().await;
        // Someone else may have been quicker.
        if let [(Speaks::Mixed, address)] = core.hub.ports()[..] {
            return (core, address);
        }
    }
}

/// A server that keeps everyone waiting.
async fn silent() -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a port");
    let port = listener.local_addr().expect("an address").port();
    tokio::spawn(wait_on(listener));
    port
}

async fn wait_on(listener: TcpListener) {
    let mut clients = Vec::new();
    while let Ok(client) = listener.accept().await {
        clients.push(client);
    }
}

async fn ask(address: SocketAddr, host: &str, port: u16) -> TcpStream {
    let mut stream = TcpStream::connect(address).await.expect("the core");
    let asked = format!("CONNECT {host}:{port} HTTP/1.1\r\n\r\n");
    stream.write_all(asked.as_bytes()).await.expect("the core");
    let mut answer = [0; 39];
    stream.read_exact(&mut answer).await.expect("an answer");
    stream
}

/// Connects to a name, and gives what the connection goes through, with the last first.
async fn chain_for(core: &Core, address: SocketAddr, host: &str) -> Vec<String> {
    // Each has a target of its own. Here all have the same address, and a client that gets the port that the core has for
    // the same target is taken for the core itself.
    let port = silent().await;
    let stream = ask(address, host, port).await;
    let own = stream.local_addr().expect("an address").port();
    for _ in 0..500 {
        let all = core.hub.now().connections.all();
        let found = all
            .iter()
            .find(|open| open.session.connection.src_port == own);
        if let Some(open) = found {
            return open.chain.clone();
        }
        sleep(Duration::from_millis(10)).await;
    }
    panic!("no connection to {host}");
}

/// Connects to a name, and gives the member that the connection goes through.
async fn member_for(core: &Core, address: SocketAddr, host: &str) -> String {
    chain_for(core, address, host).await.swap_remove(0)
}

/// Whether the core ends a connection, as there is no way for it.
async fn is_refused(address: SocketAddr, host: &str, port: u16) -> bool {
    let mut stream = ask(address, host, port).await;
    let mut answer = Vec::new();
    let all = stream.read_to_end(&mut answer);
    timeout(Duration::from_secs(8), all).await.is_ok()
}

/// Waits until something is so.
async fn until(what: &str, mut is_so: impl AsyncFnMut() -> bool) {
    for _ in 0..600 {
        if is_so().await {
            return;
        }
        sleep(Duration::from_millis(50)).await;
    }
    panic!("never: {what}");
}

const HOSTS: &str = "hosts: {'+.example': 127.0.0.1}
proxies:
- {name: a, type: direct}
- {name: b, type: direct}
- {name: c, type: direct}
";

/// The pages that proxies are tested with.
#[derive(Default)]
struct Pages {
    port: u16,
    /// Answers that no name has an address.
    names: u16,
    all: Page,
    first: Page,
    second: Page,
}

#[derive(Default)]
struct Page {
    is_down: AtomicBool,
    asked: AtomicUsize,
}

impl Page {
    fn set_down(&self, is_down: bool) {
        self.is_down.store(is_down, Relaxed);
    }

    fn asked(&self) -> usize {
        self.asked.load(Relaxed)
    }

    /// Waits for so many more tests, and until what came of them is noted.
    async fn until_asked(&self, more: usize) {
        let before = self.asked();
        until("the page is asked", async || self.asked() >= before + more).await;
        sleep(Duration::from_millis(300)).await;
    }
}

/// Says that no name has an address.
async fn no_names(socket: UdpSocket) -> io::Result<()> {
    let mut buffer = [0; 1000];
    loop {
        let (_, from) = socket.recv_from(&mut buffer).await?;
        let labels = buffer[12..].iter().position(|byte| *byte == 0);
        let end = 12 + labels.expect("a name") + 5;
        let head = [0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
        let answer = [&buffer[..2], &head, &buffer[12..end]].concat();
        socket.send_to(&answer, from).await?;
    }
}

impl Pages {
    async fn open() -> Arc<Self> {
        let any = (Ipv4Addr::LOCALHOST, 0);
        let listener = TcpListener::bind(any).await.expect("a port");
        let names = UdpSocket::bind(any).await.expect("a socket");
        let pages = Arc::new(Self {
            port: listener.local_addr().expect("an address").port(),
            names: names.local_addr().expect("an address").port(),
            ..Self::default()
        });
        tokio::spawn(no_names(names));
        let own = Arc::clone(&pages);
        tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                let pages = Arc::clone(&own);
                tokio::spawn(async move {
                    let mut buffer = [0; 1000];
                    let count = client.read(&mut buffer).await?;
                    let asked = String::from_utf8_lossy(&buffer[..count]);
                    let page = match asked.split(' ').nth(1) {
                        Some("/all") => &pages.all,
                        Some("/first") => &pages.first,
                        Some("/second") => &pages.second,
                        _ => return Ok(()),
                    };
                    // Any answer shows that there is a way, but the profile wants a certain one.
                    let status = if page.is_down.load(Relaxed) { 200 } else { 204 };
                    let answer = format!("HTTP/1.1 {status} x\r\nContent-Length: 0\r\n\r\n");
                    client.write_all(answer.as_bytes()).await?;
                    page.asked.fetch_add(1, Relaxed);
                    io::Result::Ok(())
                });
            }
        });
        pages
    }

    /// A profile with a group named `all`. The groups `first` and `second` work for as long as the page of each does:
    /// without it, all of their members are dead, and then they refuse what goes through them.
    fn profile(&self, group: &str) -> String {
        let (page, names) = (self.port, self.names);
        let inner = |name: &str, member: &str| {
            format!(
                "{{name: {name}, type: fallback, proxies: [REJECT, {member}], url: 'http://127.0.0.1:{page}/{name}', expected-status: 204, interval: 1, lazy: false}}"
            )
        };
        let (first, second) = (inner("first", "a"), inner("second", "b"));
        format!(
            "{HOSTS}dns: {{enable: true, use-system-hosts: false, nameserver: ['127.0.0.1:{names}']}}
proxy-groups:
- {first}
- {second}
- {{name: all, url: 'http://127.0.0.1:{page}/all', {group}}}
rules: ['MATCH,all']
"
        )
    }

    /// Waits until `first` and `second` are as their pages say.
    async fn settle(&self) {
        tokio::join!(self.first.until_asked(2), self.second.until_asked(2));
    }

    /// Gives what a connection goes through.
    async fn way(&self, core: &Core, address: SocketAddr) -> String {
        let chain = chain_for(core, address, "x.example").await;
        chain.join(" ")
    }

    async fn until_way(&self, core: &Core, address: SocketAddr, wanted: &str) {
        until(wanted, async || self.way(core, address).await == wanted).await;
    }
}

#[tokio::test]
async fn members_take_turns() {
    let pages = Pages::open().await;
    let group = "type: load-balance, strategy: round-robin, proxies: [a, b, c]";
    let (core, address) = start(&pages.profile(group)).await;
    let mut members = Vec::new();
    for _ in 0..6 {
        members.push(member_for(&core, address, "one.example").await);
    }
    assert_eq!(members[..3], members[3..]);
    assert_eq!(members[..3].iter().collect::<BTreeSet<_>>().len(), 3);
}

#[tokio::test]
async fn the_profile_picks_a_member() {
    let of = |groups: &str| format!("{HOSTS}proxy-groups: [{groups}]\nrules: ['MATCH,g']\n");
    let inner = "{name: h, type: select, proxies: [a, b], default-selected: b}";
    for (groups, wanted) in [
        ("{name: g, type: select, proxies: [a, b]}".to_owned(), "a g"),
        (
            "{name: g, type: select, proxies: [a, b], default-selected: b}".to_owned(),
            "b g",
        ),
        (
            format!("{{name: g, type: select, proxies: [a, h], default-selected: h}}, {inner}"),
            "b h g",
        ),
        (
            format!("{{name: g, type: fallback, proxies: [h, a]}}, {inner}"),
            "b h g",
        ),
    ] {
        let (core, address) = start(&of(&groups)).await;
        let chain = chain_for(&core, address, "x.example").await;
        assert_eq!(chain.join(" "), wanted, "{groups}");
    }
}

/// These two names have a meaning for providers, and none for groups.
#[tokio::test]
async fn a_group_has_its_own_members_whatever_its_name_is() {
    let profile = format!(
        "{HOSTS}proxy-providers: {{GLOBAL: {{type: inline, payload: [{{name: d, type: direct}}]}}}}
proxy-groups: [{{name: default, type: select, proxies: [b]}}, {{name: of, type: select, use: [GLOBAL]}}]
rules: ['DOMAIN,d.example,of', 'MATCH,default']
"
    );
    let (core, address) = start(&profile).await;
    let chain = chain_for(&core, address, "x.example").await;
    assert_eq!(chain, ["b", "default"]);
    let chain = chain_for(&core, address, "d.example").await;
    assert_eq!(chain, ["d", "of"]);
}

#[test]
fn groups_in_a_ring_are_refused() {
    let why = config(
        "proxy-groups:
- {name: a, type: select, proxies: [b]}
- {name: b, type: fallback, proxies: [c]}
- {name: c, type: url-test, proxies: [a]}",
    );
    let why = why.expect_err("a ring").to_string();
    assert!(why.contains("loop is detected"), "{why}");
}

/// The profile picks a proxy of a list that nobody fetches yet. It did not ask for another one, and not for what stands in
/// for the list either.
#[tokio::test]
async fn a_pick_that_is_not_there_yet_lets_nothing_out() {
    for payload in ["", ", payload: [{name: one, type: direct}]"] {
        let port = silent().await;
        let profile = format!(
            "{HOSTS}proxy-providers: {{far: {{type: http, url: 'http://192.0.2.1/list', path: far.yaml{payload}}}}}
proxy-groups:
- {{name: picked, type: select, proxies: [a], use: [far], default-selected: one}}
- {{name: any, type: select, proxies: [a], use: [far]}}
rules: ['DOMAIN,picked.example,picked', 'MATCH,any']
"
        );
        let (core, address) = start(&profile).await;
        let chain = chain_for(&core, address, "x.example").await;
        assert_eq!(chain, ["a", "any"]);
        let mut lines = core.hub.now().log.listen();
        assert!(
            is_refused(address, "picked.example", port).await,
            "it went out directly"
        );
        let all = std::iter::from_fn(|| lines.try_recv().ok());
        let why = "picked cannot pick a member: the file of its provider far is not read yet";
        let told = all.filter(|line| line.text.contains(why));
        // Trying again would be of no use.
        assert_eq!(told.count(), 1);
    }
}

/// The proxies of a provider are tested as those that a group names, with its own page or that of the group.
#[tokio::test]
async fn a_member_from_an_inline_provider_is_left_when_it_dies() {
    for (check, group) in [
        (
            "",
            "url: 'PAGE', interval: 1, expected-status: 204, lazy: false",
        ),
        (
            "health-check: {enable: true, url: 'PAGE', interval: 1, expected-status: 204, lazy: false}",
            "interval: 3600",
        ),
    ] {
        let pages = Pages::open().await;
        let page = format!("http://127.0.0.1:{}/all", pages.port);
        let profile = format!(
            "{HOSTS}proxy-providers: {{own: {{type: inline, payload: [{{name: dead, type: reject}}, {{name: d, type: direct}}], {check}}}}}
proxy-groups: [{{name: all, type: fallback, use: [own], {group}}}]
rules: ['MATCH,all']
"
        );
        let (core, address) = start(&profile.replace("PAGE", &page)).await;
        pages.until_way(&core, address, "d all").await;
        // No member works now, and then it is the first.
        pages.all.set_down(true);
        let (port, asked) = (silent().await, pages.all.asked());
        until("it is tested", async || {
            // A provider is not tested while nobody uses it.
            drop(ask(address, "x.example", port).await);
            pages.all.asked() > asked + 1
        })
        .await;
        until("the first is used", async || {
            is_refused(address, "x.example", port).await
        })
        .await;
        pages.all.set_down(false);
        pages.until_way(&core, address, "d all").await;
    }
}

#[tokio::test]
async fn a_member_that_dies_is_left_until_it_comes_back() {
    for kind in ["fallback", "url-test, tolerance: 60000"] {
        let pages = Pages::open().await;
        pages.second.set_down(true);
        let group = format!("type: {kind}, proxies: [first, second], interval: 1, lazy: false");
        let (core, address) = start(&pages.profile(&group)).await;
        pages.until_way(&core, address, "a first all").await;
        pages.first.set_down(true);
        pages.second.set_down(false);
        pages.until_way(&core, address, "b second all").await;
        pages.first.set_down(false);
        pages.settle().await;
        if kind == "fallback" {
            pages.until_way(&core, address, "a first all").await;
        } else {
            // It would have to be faster by a minute.
            assert_eq!(pages.way(&core, address).await, "b second all");
        }
    }
}

#[tokio::test]
async fn a_dead_member_has_no_turn() {
    let pages = Pages::open().await;
    pages.first.set_down(true);
    let group = "type: load-balance, strategy: round-robin, proxies: [first, second], interval: 1, lazy: false";
    let (core, address) = start(&pages.profile(group)).await;
    pages.settle().await;
    pages.all.until_asked(2).await;
    for _ in 0..4 {
        assert_eq!(pages.way(&core, address).await, "b second all");
    }
    pages.first.set_down(false);
    pages.until_way(&core, address, "a first all").await;
    assert_eq!(pages.way(&core, address).await, "b second all");
}

/// There is an hour until the next test. A connection that is refused does not wait for that.
#[tokio::test]
async fn members_are_tested_once_a_connection_is_refused() {
    let pages = Pages::open().await;
    // It is tried more than once, and that must not be what counts.
    let group = "type: fallback, proxies: [first, second], interval: 3600, max-failed-times: 100";
    let (_core, address) = start(&pages.profile(group)).await;
    pages.settle().await;
    let asked = pages.all.asked();
    assert!(is_refused(address, "x.example", 1).await);
    until("the members are tested", async || pages.all.asked() > asked).await;
}

#[tokio::test]
async fn members_are_tested_after_so_many_failures() {
    let pages = Pages::open().await;
    let group = "type: fallback, proxies: [first, second], interval: 3600, max-failed-times: 3, timeout: 60000";
    let (core, address) = start(&pages.profile(group)).await;
    pages.settle().await;
    let asked = pages.all.asked();
    // Nothing is tried again if a name has no address.
    assert!(is_refused(address, "a.test", 1).await);
    // That another connection comes about directly tells nothing of a proxy.
    assert_eq!(pages.way(&core, address).await, "a first all");
    assert!(is_refused(address, "a.test", 1).await);
    sleep(Duration::from_millis(500)).await;
    assert_eq!(pages.all.asked(), asked);
    assert!(is_refused(address, "a.test", 1).await);
    until("the members are tested", async || pages.all.asked() > asked).await;
}

#[tokio::test]
async fn a_lazy_group_is_tested_only_while_it_is_used() {
    let pages = Pages::open().await;
    let group = "type: fallback, proxies: [a, b], interval: 1";
    let (core, address) = start(&pages.profile(group)).await;
    sleep(Duration::from_millis(2500)).await;
    assert_eq!(pages.all.asked(), 2);
    until("it is tested", async || {
        pages.way(&core, address).await;
        pages.all.asked() >= 6
    })
    .await;
}

#[tokio::test]
async fn tests_go_on_until_the_profile_ends() {
    let pages = Pages::open().await;
    let profile = pages.profile("type: url-test, proxies: [a, b], interval: 1, lazy: false");
    let all_asked = || [&pages.all, &pages.first, &pages.second].map(Page::asked);
    let (core, _) = start(&profile).await;
    pages.all.until_asked(6).await;
    // Someone may still look at the old one.
    let _old = core.hub.now();
    let change = core.change(config("{}").expect("a config")).await;
    change.expect("a change");
    sleep(Duration::from_millis(300)).await;
    let asked = all_asked();
    sleep(Duration::from_millis(2500)).await;
    assert_eq!(all_asked(), asked);

    // The next one has its own, and they end with the core.
    let change = core.change(config(&profile).expect("a config")).await;
    change.expect("a change");
    pages.all.until_asked(4).await;
    let _last = core.hub.now();
    core.close().await;
    sleep(Duration::from_millis(300)).await;
    let asked = all_asked();
    sleep(Duration::from_millis(2500)).await;
    assert_eq!(all_asked(), asked);
}

/// Packets go through what the group uses, and not through the member that comes first.
#[tokio::test]
async fn packets_take_the_member_that_works() {
    let pages = Pages::open().await;
    pages.first.set_down(true);
    let group = "type: fallback, proxies: [first, second], interval: 1, lazy: false";
    let (core, address) = start(&pages.profile(group)).await;
    pages.until_way(&core, address, "b second all").await;
    let any = (Ipv4Addr::LOCALHOST, 0);
    let target = UdpSocket::bind(any).await.expect("a socket");
    let client = UdpSocket::bind(any).await.expect("a socket");
    let port = target.local_addr().expect("an address").port();
    let packet = [
        &b"\0\0\0\x03\x09x.example"[..],
        &port.to_be_bytes(),
        b"hello",
    ]
    .concat();
    client.send_to(&packet, address).await.expect("the core");
    let mut buffer = [0; 100];
    let came = timeout(Duration::from_secs(8), target.recv_from(&mut buffer)).await;
    let (count, _) = came.expect("soon").expect("a packet");
    assert_eq!(&buffer[..count], b"hello");
    let own = client.local_addr().expect("an address").port();
    let all = core.hub.now().connections.all();
    let open = (all.iter())
        .find(|open| open.session.connection.src_port == own)
        .expect("the packet");
    assert_eq!(open.chain.join(" "), "b second all");
}

/// What this core cannot use yet: a proxy of a protocol that it does not know, and a group with the file of a provider.
/// Another proxy has to be taken once it learns this one. Gives the profile, and what the log says of each connection that
/// would have to go through it.
fn lacked() -> [(String, &'static str); 3] {
    let list = "type: http, url: 'http://192.0.2.1/list', path: list.yaml";
    let of_list = |more: &str| {
        let list = format!("  list: {{{list}{more}}}\n");
        (format!("proxy-providers:\n{list}"), "list is not read yet")
    };
    [
        (
            format!("{FAR}proxy-providers:\n"),
            "Ssh is not supported yet",
        ),
        of_list(""),
        of_list(", payload: [{name: one, type: direct}]"),
    ]
}

const FAR: &str = "- {name: far, type: ssh, server: 192.0.2.1, port: 1, username: a}\n";

/// Profiles with a group named `all` that would go out directly once it leaves `far`, or before it ever comes to it. Each
/// is there without tests, and with tests that are over soon. Gives what the log has to say, too.
fn around_far(pages: &Pages) -> Vec<(String, &'static str)> {
    let page = format!("url: 'http://127.0.0.1:{}/all'", pages.port);
    let mut profiles = Vec::new();
    for (top, why) in lacked() {
        let far = if top.contains(FAR) {
            ""
        } else {
            ", {name: far, type: select, use: [list]}"
        };
        for often in ["", ", interval: 1, lazy: false"] {
            let tested = format!("{page}{often}");
            let mut add = |kind: &str, members: &str, more: &str| {
                let profile = format!(
                    "{HOSTS}{top}  empty: {{type: inline, payload: [{{name: d, type: direct}}]}}
proxy-groups: [{{name: all, type: {kind}, proxies: [{members}], {tested}}}{far}{more}]
rules: ['MATCH,all', 'MATCH,DIRECT']
"
                );
                profiles.push((profile, why));
            };
            for kind in [
                "fallback",
                "url-test",
                "load-balance, strategy: round-robin",
                "load-balance, strategy: consistent-hashing",
                "load-balance, strategy: sticky-sessions",
            ] {
                add(kind, "far, DIRECT", "");
                if kind != "fallback" {
                    add(kind, "DIRECT, far", "");
                }
                // A group that ends at the target, and one that has nothing but what stands in for no member.
                let near = ", {name: near, type: select, proxies: [DIRECT, far]}";
                add(kind, "far, near", near);
                let none = ", {name: none, type: select, use: [empty], filter: nobody}";
                add(kind, "far, none", none);
                // Groups that end at the proxy.
                let picked =
                    ", {name: picked, type: select, proxies: [a, far], default-selected: far}";
                add(kind, "picked, DIRECT", picked);
                let deep = ", {name: deep, type: fallback, proxies: [deeper]}, {name: deeper, type: select, proxies: [far]}";
                add(kind, "deep, DIRECT", deep);
                // It is the inner one that leaves the proxy.
                let inner =
                    format!(", {{name: inner, type: {kind}, proxies: [far, DIRECT], {tested}}}");
                add(kind, "inner", &inner);
                add("select", "inner", &inner);
            }
        }
    }
    profiles
}

/// Starts a core, and waits for its tests if it has any.
async fn start_tested(pages: &Pages, profile: &str) -> (Core, SocketAddr) {
    let (core, address) = start(profile).await;
    if profile.contains("interval: 1") {
        let asked = pages.all.asked();
        // Some have no member that gets to the page.
        let any = async { until("asked", async || pages.all.asked() > asked).await };
        let _ = timeout(Duration::from_millis(1500), any).await;
        sleep(Duration::from_millis(300)).await;
    }
    (core, address)
}

/// Tries all profiles at the same time. Gives what is wrong with any.
async fn try_all<F>(
    pages: &Arc<Pages>,
    profiles: Vec<(String, &'static str)>,
    what_is_wrong: impl Fn(Core, SocketAddr, &'static str) -> F + Copy + 'static,
) -> String
where
    F: Future<Output = Option<String>>,
{
    let mut tasks = JoinSet::new();
    for (profile, why) in profiles {
        let pages = Arc::clone(pages);
        tasks.spawn_local(async move {
            let (core, address) = start_tested(&pages, &profile).await;
            let wrong = what_is_wrong(core, address, why).await?;
            Some(format!("{wrong} with {profile}"))
        });
    }
    let wrong = tasks.join_all().await;
    wrong.into_iter().flatten().collect::<Vec<_>>().join("\n")
}

/// That a test fails says nothing about what this core cannot use. So nothing may leave it for the target.
#[tokio::test]
async fn no_group_goes_around_what_cannot_be_used() {
    let pages = Pages::open().await;
    let port = silent().await;
    let wrong = try_all(
        &pages,
        around_far(&pages),
        move |core, address, why| async move {
            let mut lines = core.hub.now().log.listen();
            // Members may take turns, and each name may have another one.
            for host in ["a.example", "b.example", "c.example"] {
                if !is_refused(address, host, port).await {
                    return Some(format!("{host} went out"));
                }
                let told = std::iter::from_fn(|| lines.try_recv().ok());
                let told: Vec<_> = told.map(|line| line.text).collect();
                if !told.iter().any(|line| line.contains(why)) {
                    return Some(format!("{host} was refused for {told:?}"));
                }
            }
            None
        },
    );
    let wrong = LocalSet::new().run_until(wrong).await;
    assert!(wrong.is_empty(), "{wrong}");
}

/// Sends a packet to a name through the core. Gives whether the target gets it, and what the log says until then.
async fn packet_arrives(core: &Core, address: SocketAddr) -> (bool, Vec<String>) {
    let any = (Ipv4Addr::LOCALHOST, 0);
    let target = UdpSocket::bind(any).await.expect("a socket");
    let client = UdpSocket::bind(any).await.expect("a socket");
    let port = target.local_addr().expect("an address").port();
    let packet = [
        &b"\0\0\0\x03\x09x.example"[..],
        &port.to_be_bytes(),
        b"hello",
    ]
    .concat();
    let mut lines = core.hub.now().log.listen();
    client.send_to(&packet, address).await.expect("the core");
    let (mut buffer, mut told) = ([0; 100], Vec::new());
    for _ in 0..80 {
        let came = timeout(Duration::from_millis(100), target.recv_from(&mut buffer));
        if came.await.is_ok() {
            return (true, told);
        }
        told.extend(std::iter::from_fn(|| lines.try_recv().ok()).map(|line| line.text));
        if told.iter().any(|line| line.contains("error: ")) {
            break;
        }
    }
    (false, told)
}

#[tokio::test]
async fn no_packet_goes_around_what_cannot_be_used() {
    let pages = Pages::open().await;
    let mut profiles = around_far(&pages);
    // These leave a packet to the next rule, and that one goes to the target.
    let why = "Ssh is not supported yet";
    for (members, more) in [
        ("far, PASS", ""),
        (
            "far, none",
            ", {name: none, type: select, proxies: [DIRECT], disable-udp: true}",
        ),
    ] {
        for first in [
            "fallback",
            "url-test",
            "load-balance, strategy: round-robin",
        ] {
            let (one, other) = members.split_once(", ").expect("two");
            let turned = format!("{other}, {one}");
            for members in [members, &turned] {
                if first == "fallback" && members == turned {
                    // It has no need of the other one.
                    continue;
                }
                let profile = format!(
                    "{HOSTS}{FAR}proxy-groups: [{{name: all, type: {first}, proxies: [{members}]}}{more}]
rules: ['MATCH,all', 'MATCH,DIRECT']
"
                );
                profiles.push((profile, why));
            }
        }
    }
    let wrong = try_all(&pages, profiles, |core, address, why| async move {
        for _ in 0..2 {
            let (arrives, told) = packet_arrives(&core, address).await;
            if arrives {
                return Some("a packet went out".to_owned());
            }
            if !told.iter().any(|line| line.contains(why)) {
                return Some(format!("a packet was refused for {told:?}"));
            }
        }
        None
    });
    let wrong = LocalSet::new().run_until(wrong).await;
    assert!(wrong.is_empty(), "{wrong}");
}

/// Whoever runs the server of DNS would learn where a packet wanted to go that never went.
#[tokio::test]
async fn nobody_is_asked_for_the_address_of_a_packet_that_is_refused() {
    let any = (Ipv4Addr::LOCALHOST, 0);
    for members in ["far", "far, DIRECT"] {
        let names = UdpSocket::bind(any).await.expect("a socket");
        let port = names.local_addr().expect("an address").port();
        let profile = format!(
            "dns: {{enable: true, use-system-hosts: false, nameserver: ['127.0.0.1:{port}']}}
proxies:
{FAR}proxy-groups: [{{name: all, type: url-test, url: ' ', proxies: [{members}]}}]
rules: ['MATCH,all']
"
        );
        let (core, address) = start(&profile).await;
        let (_, told) = packet_arrives(&core, address).await;
        let is_told = told.iter().any(|line| line.contains("not supported yet"));
        assert!(is_told, "{told:?}");
        let asked = names.try_recv_from(&mut [0; 1000]);
        assert!(asked.is_err(), "{members}: {asked:?}");
    }
}

/// What the profile itself sends to the target goes there, and what has another way takes it.
#[tokio::test]
async fn what_cannot_be_used_holds_up_nothing_else() {
    for (groups, wanted) in [
        (
            "{name: all, type: select, proxies: [DIRECT, far]}",
            "DIRECT all",
        ),
        (
            "{name: all, type: select, proxies: [far, a], default-selected: a}",
            "a all",
        ),
        (
            "{name: all, type: fallback, proxies: [near, b]}, {name: near, type: select, proxies: [a, far]}",
            "a near all",
        ),
        (
            "{name: all, type: select, proxies: [near, far]}, {name: near, type: url-test, proxies: [a, b]}",
            "a near all",
        ),
        // The first one works, and then nobody asks for the others.
        ("{name: all, type: fallback, proxies: [a, far]}", "a all"),
        (
            "{name: all, type: fallback, proxies: [near, far]}, {name: near, type: fallback, proxies: [a, far]}",
            "a near all",
        ),
    ] {
        let profile = format!("{HOSTS}{FAR}proxy-groups: [{groups}]\nrules: ['MATCH,all']\n");
        let (core, address) = start(&profile).await;
        let chain = chain_for(&core, address, "x.example").await;
        assert_eq!(chain.join(" "), wanted, "{groups}");
    }
}
