//! Groups and providers at work.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use clash_core::config::raw::Profile;
use clash_core::config::{Config, Surroundings};
use clash_core::{Core, Speaks};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::sleep;

/// A folder of its own, which is gone at the end.
struct Home(PathBuf);

impl Home {
    fn new(name: &str) -> Self {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("a folder");
        Self(path)
    }

    async fn start(&self, more: &str) -> (Core, SocketAddr) {
        loop {
            let any = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("a port");
            let port = any.local_addr().expect("an address").port();
            drop(any);
            let profile = format!("mixed-port: {port}\n{more}");
            let profile = Profile::read(profile.as_bytes()).expect("a profile");
            let surroundings = Surroundings {
                home: self.0.clone(),
                ..Surroundings::default()
            };
            let core = Core::new(Config::new(profile, &surroundings).expect("a config"));
            let core = core.expect("a core");
            core.open().await;
            // Someone else may have been quicker.
            if let [(Speaks::Mixed, address)] = core.hub.ports()[..] {
                return (core, address);
            }
        }
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A server that keeps everyone waiting.
async fn silent() -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a port");
    let port = listener.local_addr().expect("an address").port();
    tokio::spawn(async move {
        let mut clients = Vec::new();
        while let Ok(client) = listener.accept().await {
            clients.push(client);
        }
    });
    port
}

/// Connects to a name, and gives the member that the connection goes through.
async fn member_for(core: &Core, address: SocketAddr, host: &str, port: u16) -> String {
    let mut stream = TcpStream::connect(address).await.expect("the core");
    let asked = format!("CONNECT {host}:{port} HTTP/1.1\r\n\r\n");
    stream.write_all(asked.as_bytes()).await.expect("the core");
    let mut answer = [0; 39];
    stream.read_exact(&mut answer).await.expect("an answer");
    let own = stream.local_addr().expect("an address").port();
    for _ in 0..100 {
        let all = core.hub.now().connections.all();
        let found = all
            .iter()
            .find(|open| open.session.connection.src_port == own);
        if let Some(open) = found {
            return open.chain[0].clone();
        }
        sleep(Duration::from_millis(10)).await;
    }
    panic!("no connection to {host}");
}

const HOSTS: &str = "hosts: {'+.example': 127.0.0.1}
proxies:
- {name: a, type: direct}
- {name: b, type: direct}
- {name: c, type: direct}
";

/// A page that proxies are tested with.
async fn page() -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a port");
    let port = listener.local_addr().expect("an address").port();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = client.read(&mut [0; 1000]).await;
                client.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await
            });
        }
    });
    port
}

fn balance(strategy: &str, page: u16) -> String {
    format!(
        "{HOSTS}proxy-groups: [{{name: all, type: load-balance, strategy: {strategy}, proxies: [a, b, c], url: 'http://127.0.0.1:{page}/'}}]
rules: ['MATCH,all']
"
    )
}

#[tokio::test]
async fn members_take_turns() {
    let home = Home::new("members_take_turns");
    let (core, address) = home.start(&balance("round-robin", page().await)).await;
    let port = silent().await;
    let mut members = Vec::new();
    for _ in 0..6 {
        members.push(member_for(&core, address, "one.example", port).await);
    }
    assert_eq!(members[..3], members[3..]);
    assert_eq!(members[..3].iter().collect::<BTreeSet<_>>().len(), 3);
}

#[tokio::test]
async fn a_pick_is_there_after_a_new_start() {
    let home = Home::new("a_pick_is_there_after_a_new_start");
    let port = silent().await;
    let groups =
        "proxy-groups: [{name: pick, type: select, proxies: [a, b]}]\nrules: ['MATCH,pick']\n";
    let profile = format!("external-controller: 127.0.0.1:0\n{HOSTS}{groups}");
    let (core, address) = home.start(&profile).await;
    assert_eq!(member_for(&core, address, "x.example", port).await, "a");
    let mut api = TcpStream::connect(core.hub.api_ports()[0])
        .await
        .expect("the API");
    let asked = b"PUT /proxies/pick HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 12\r\n\r\n{\"name\":\"b\"}";
    api.write_all(asked).await.expect("the API");
    api.read_to_end(&mut Vec::new()).await.expect("an answer");
    assert_eq!(member_for(&core, address, "x.example", port).await, "b");
    core.close().await;

    let (core, address) = home.start(&profile).await;
    assert_eq!(member_for(&core, address, "x.example", port).await, "b");
    core.close().await;
    let (core, address) = home
        .start(&format!("profile: {{store-selected: false}}\n{profile}"))
        .await;
    assert_eq!(member_for(&core, address, "x.example", port).await, "a");
}

#[tokio::test]
async fn files_of_providers_are_kept_and_read_again() {
    let home = Home::new("files_of_providers");
    let port = silent().await;
    let list = |name: &str| format!("proxies: [{{name: {name}, type: direct}}]");
    std::fs::write(home.0.join("own.yaml"), list("first")).expect("a file");
    std::fs::write(home.0.join("copy.yaml"), list("copied")).expect("a file");
    // Nobody answers at the address of the second. Its copy is as good.
    let profile = "proxy-providers:
  own: {type: file, path: own.yaml}
  far: {type: http, url: 'http://127.0.0.1:1/', path: copy.yaml, interval: 3600}
proxy-groups:
- {name: near, type: select, use: [own]}
- {name: distant, type: select, use: [far]}
rules: ['DOMAIN,far.example,distant', 'MATCH,near']
";
    let hosts = HOSTS.split_once("proxies:").expect("hosts").0;
    let (core, address) = home.start(&format!("{hosts}{profile}")).await;
    assert_eq!(member_for(&core, address, "x.example", port).await, "first");
    assert_eq!(
        member_for(&core, address, "far.example", port).await,
        "copied"
    );
    std::fs::write(home.0.join("own.yaml"), "nonsense").expect("a file");
    sleep(Duration::from_secs(6)).await;
    assert_eq!(member_for(&core, address, "x.example", port).await, "first");
    std::fs::write(home.0.join("own.yaml"), list("second")).expect("a file");
    for _ in 0..80 {
        if member_for(&core, address, "x.example", port).await == "second" {
            return;
        }
        sleep(Duration::from_millis(100)).await;
    }
    panic!("the file was not read again");
}

#[tokio::test]
async fn nobody_goes_through_before_the_members_are_there() {
    let home = Home::new("nobody_goes_through");
    let port = silent().await;
    // The provider is as slow as its server. Until then the group is empty, and an empty group lets all out directly.
    let profile = format!(
        "proxy-providers: {{slow: {{type: http, url: 'http://127.0.0.1:{port}/', path: slow.yaml}}}}
proxy-groups: [{{name: from, type: select, use: [slow]}}]
rules: ['MATCH,from']
"
    );
    let own = home.0.clone();
    let any = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a port");
    let address = any.local_addr().expect("an address");
    drop(any);
    let profile = format!("mixed-port: {}\n{profile}", address.port());
    let profile = Profile::read(profile.as_bytes()).expect("a profile");
    let surroundings = Surroundings {
        home: own,
        ..Surroundings::default()
    };
    let core = Core::new(Config::new(profile, &surroundings).expect("a config")).expect("a core");
    let hub = std::sync::Arc::clone(&core.hub);
    let opening = tokio::spawn(async move { core.open().await });
    let mut stream = loop {
        assert!(!opening.is_finished(), "the file is given up at once");
        match TcpStream::connect(address).await {
            Ok(stream) => break stream,
            Err(_) => sleep(Duration::from_millis(10)).await,
        }
    };
    let asked = format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n");
    stream.write_all(asked.as_bytes()).await.expect("the core");
    let mut answer = Vec::new();
    // It ends, as the client is turned away.
    let ended = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut answer)).await;
    assert!(ended.is_ok(), "{answer:?}");
    let all = hub.now().connections.all();
    assert!(all.iter().all(|open| open.session.connection.src_port == 0));
    opening.abort();
}

/// The rules may lead what fetches a list to the very group that waits for it.
#[tokio::test]
async fn a_group_may_fetch_its_own_members() {
    let home = Home::new("a_group_may_fetch_its_own_members");
    let port = silent().await;
    let web = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a port");
    let from = web.local_addr().expect("an address").port();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = web.accept().await {
            let _ = client.read(&mut [0; 1000]).await;
            let list = "proxies: [{name: one, type: direct}]";
            let length = list.len();
            let answer = format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n{list}");
            client.write_all(answer.as_bytes()).await.expect("the core");
        }
    });
    let profile = format!(
        "{HOSTS}proxy-providers: {{far: {{type: http, url: 'http://list.example:{from}/', path: far.yaml}}}}
proxy-groups: [{{name: from, type: select, use: [far]}}]
rules: ['MATCH,from']
"
    );
    let (core, address) = home.start(&profile).await;
    assert_eq!(member_for(&core, address, "x.example", port).await, "one");
}

/// Whoever names what is used in place of members that are missing asked for it. Nobody asked for the direct way.
#[tokio::test]
async fn a_group_without_members_goes_where_the_profile_says() {
    let port = silent().await;
    for (fallback, wanted) in [("empty-fallback: b, ", Some("b")), ("", None)] {
        let home = Home::new("a_group_without_members");
        let profile = format!(
            "{HOSTS}proxy-providers: {{own: {{type: file, path: own.yaml}}}}
proxy-groups: [{{name: from, type: select, {fallback}use: [own]}}]
rules: ['MATCH,from']
"
        );
        let (core, address) = home.start(&profile).await;
        if let Some(wanted) = wanted {
            assert_eq!(member_for(&core, address, "x.example", port).await, wanted);
            continue;
        }
        let mut lines = core.hub.now().log.listen();
        let mut stream = TcpStream::connect(address).await.expect("the core");
        let asked = format!("CONNECT x.example:{port} HTTP/1.1\r\n\r\n");
        stream.write_all(asked.as_bytes()).await.expect("the core");
        let mut answer = Vec::new();
        let all = stream.read_to_end(&mut answer);
        let ended = tokio::time::timeout(Duration::from_secs(4), all).await;
        assert!(ended.is_ok(), "it went out directly");
        let all = std::iter::from_fn(|| lines.try_recv().ok());
        let told = all.filter(|line| line.text.contains("from has no member"));
        assert_eq!(told.count(), 1);
    }
}
