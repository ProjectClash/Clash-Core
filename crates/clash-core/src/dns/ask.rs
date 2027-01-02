//! Asks servers.

use std::collections::VecDeque;
use std::fmt;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use h2::client::SendRequest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, timeout};
use tokio_rustls::client::TlsStream;

use super::message::{A, AAAA, Message, OPT, Piece, Record};
use super::system::{self, Servers};
use super::{Asking, Part, Resolver, first_of};
use crate::base64;
use crate::config::{NameServer, Transport};
use crate::stream::BoxStream;
use crate::tls::{Client, Trust};
use crate::tunnel::Tunnel;
use crate::url::Url;
use crate::web::{Answer, Link, Request};

/// How long a server may take.
const PATIENCE: Duration = Duration::from_secs(5);
/// How many connections with nothing to do are kept.
const SPARE: usize = 8;
/// How long they are kept.
const SPARE_TIME: Duration = Duration::from_secs(300);
/// Asked where the system names no server.
const USUAL: [&str; 2] = ["114.114.114.114:53", "8.8.8.8:53"];

/// Connections that have nothing to do, the last one used at the end.
type Spare<T> = Mutex<VecDeque<(T, Instant)>>;

fn take<T>(spare: &Spare<T>) -> Option<T> {
    let mut spare = spare.lock().unwrap_or_else(PoisonError::into_inner);
    spare.retain(|(_, since)| since.elapsed() < SPARE_TIME);
    Some(spare.pop_back()?.0)
}

fn keep<T>(spare: &Spare<T>, one: T) {
    let mut spare = spare.lock().unwrap_or_else(PoisonError::into_inner);
    if spare.len() >= SPARE {
        spare.pop_front();
    }
    spare.push_back((one, Instant::now()));
}

/// Connections to a server that speaks HTTP.
struct Links {
    /// There is none for `http:`.
    client: Option<Client>,
    /// The one that takes many requests at a time.
    many: tokio::sync::Mutex<Option<SendRequest<Bytes>>>,
    /// Whether someone waited for it for long and got nothing. The network under it may be gone.
    is_doubtful: AtomicBool,
    /// Those that take one after the other.
    spare: Spare<Link>,
}

/// Notes when nobody waits any more for an answer that did not come.
struct Waiting<'l>(&'l Links, Instant);

impl Waiting<'_> {
    /// Another server may just have been quicker. That says nothing about this one.
    const LONG: Duration = Duration::from_secs(2);
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        if self.1.elapsed() > Self::LONG {
            self.0.is_doubtful.store(true, Ordering::Relaxed);
        }
    }
}

/// How a server is reached. Servers that differ only in what is asked share one.
enum Way {
    Udp,
    Tcp,
    Tls {
        client: Client,
        spare: Option<Spare<TlsStream<BoxStream>>>,
    },
    Https(Box<(Url, Links)>),
    System {
        servers: Servers,
        /// Whether others are asked if it has none.
        has_usual: bool,
    },
    Code(u8),
    Missing(&'static str),
}

/// A server, with where it is found.
pub struct Connector {
    server: NameServer,
    way: Way,
    /// Finds the address of the server itself.
    finder: Option<Arc<Resolver>>,
    /// Whether it would have to listen on this machine, where nobody but the core can.
    is_absent: bool,
    /// Whether it was told that it is left out.
    was_told: AtomicBool,
}

impl fmt::Debug for Connector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.shown())
    }
}

/// Splits `host:port`, which was checked when the profile was read.
fn host_and_port(address: &str) -> (&str, u16) {
    let (host, port) = crate::net::split_host_port(address).unwrap_or((address, "0"));
    (host, port.parse().unwrap_or(0))
}

/// The address in a host, which may also be the name that every system has for itself.
fn own_ip(host: &str) -> Option<IpAddr> {
    if host.eq_ignore_ascii_case("localhost") {
        return Some(std::net::Ipv4Addr::LOCALHOST.into());
    }
    Some(crate::net::address(host).ok()?.ip.to_canonical())
}

/// Whether what listens at `listen` is asked at `address`.
fn is_heard_at(listen: &str, address: &str) -> bool {
    let ((listen, own), (host, port)) = (host_and_port(listen), host_and_port(address));
    let fits = |ip: IpAddr| {
        listen.is_empty() || own_ip(listen).is_some_and(|own| own.is_unspecified() || own == ip)
    };
    own != 0 && own == port && own_ip(host).is_some_and(fits)
}

impl Connector {
    /// Prepares the way to a server.
    pub fn new(server: NameServer, finder: Option<Arc<Resolver>>) -> Result<Self, String> {
        let is_true = |name: &str| server.params.get(name).is_some_and(|value| value == "true");
        let trust = Trust {
            anyone: is_true("skip-cert-verify"),
            name: server
                .params
                .get("name-cert-verify")
                .cloned()
                .unwrap_or_default(),
        };
        let way = match server.transport {
            Transport::Udp => Way::Udp,
            Transport::Tcp => Way::Tcp,
            Transport::Tls => Way::Tls {
                client: Client::new(trust, &[])?,
                spare: (!is_true("disable-reuse")).then(Spare::default),
            },
            Transport::Https if is_true("h3") => Way::Missing("HTTP/3"),
            Transport::Https => {
                let url = Url::parse(&server.address)?;
                let is_plain = url.scheme == "http";
                let client = (!is_plain).then(|| Client::new(trust, &[b"h2", b"http/1.1"]));
                let links = Links {
                    is_doubtful: AtomicBool::new(false),
                    client: client.transpose()?,
                    many: tokio::sync::Mutex::default(),
                    spare: Spare::default(),
                };
                Way::Https(Box::new((url, links)))
            }
            Transport::System => Way::System {
                servers: Servers::default(),
                has_usual: false,
            },
            Transport::Rcode => Way::Code(match &*server.address {
                "success" => 0,
                "format_error" => 1,
                "server_failure" => 2,
                "name_error" => 3,
                "not_implemented" => 4,
                _ => 5,
            }),
            Transport::Quic => Way::Missing("DNS over QUIC"),
            // The system has asked already, and nobody else may. It tells the servers of the network in use, whichever is named.
            Transport::Dhcp if system::knows_network() => Way::System {
                servers: Servers::default(),
                has_usual: false,
            },
            Transport::Dhcp => Way::Missing("DNS by DHCP"),
            Transport::Tailscale => Way::Missing("DNS of Tailscale"),
            Transport::EasyTier => Way::Missing("DNS of EasyTier"),
        };
        let own = Self {
            server,
            way,
            finder,
            is_absent: false,
            was_told: AtomicBool::new(false),
        };
        Ok(Self {
            is_absent: system::is_alone()
                && (own.host().and_then(own_ip)).is_some_and(|ip| ip.is_loopback()),
            ..own
        })
    }

    /// The host that is asked, as the profile names it.
    fn host(&self) -> Option<&str> {
        match &self.way {
            Way::Udp | Way::Tcp | Way::Tls { .. } => Some(host_and_port(&self.server.address).0),
            Way::Https(way) => Some(host_and_port(&way.0.host).0),
            _ => None,
        }
    }

    /// Whether nobody can be there. Tells it once.
    fn is_left_out(&self, tunnel: &Tunnel) -> bool {
        if !self.is_absent {
            return false;
        }
        let (via, address) = (&*self.server.proxy, &*self.server.address);
        // Behind a proxy this is the address of another machine.
        let is_here = via.is_empty()
            || via == "DIRECT"
            || via != "RULES" && tunnel.stations.get(via).is_none();
        let dns = &tunnel.config().profile.dns;
        let is_own = dns.enable
            && matches!(self.way, Way::Udp | Way::Tcp)
            && is_heard_at(&dns.listen, address);
        if !is_here || is_own {
            return false;
        }
        if !self.was_told.swap(true, Ordering::Relaxed) {
            let shown = self.shown();
            tunnel.log.warn(|| {
                format!("[DNS] {shown} is left out: nothing else can listen on this device")
            });
        }
        true
    }

    /// The servers of the system, or others if it has none.
    pub fn system() -> Self {
        Self {
            server: NameServer {
                transport: Transport::System,
                address: String::new(),
                proxy: String::new(),
                params: std::collections::BTreeMap::new(),
                prefer_h3: false,
            },
            way: Way::System {
                servers: Servers::default(),
                has_usual: true,
            },
            finder: None,
            is_absent: false,
            was_told: AtomicBool::new(false),
        }
    }

    /// The server as logs show it.
    pub fn shown(&self) -> String {
        let address = &self.server.address;
        match &self.way {
            Way::Udp => format!("udp://{address}"),
            Way::Tcp => format!("tcp://{address}"),
            Way::Tls { .. } => format!("tls://{address}"),
            Way::Https(_) => address.clone(),
            Way::System { servers, .. } => {
                let all = servers.all().into_iter().map(|ip| plain(&ip).shown());
                format!("system({})", all.collect::<Vec<_>>().join(","))
            }
            Way::Code(_) => format!("rcode://{address}"),
            Way::Missing(what) => format!("{what} {address}"),
        }
    }

    /// The answer it always gives, if it asks nobody.
    pub fn fixed(&self, question: &Message) -> Option<Message> {
        let Way::Code(code) = self.way else {
            return None;
        };
        Some(Message {
            is_response: true,
            code,
            ..question.clone()
        })
    }

    /// Drops connections, which may lead through a network that is gone.
    pub fn reset(&self) {
        match &self.way {
            Way::Tls {
                spare: Some(spare), ..
            } => {
                spare.lock().unwrap_or_else(PoisonError::into_inner).clear();
            }
            Way::Https(way) => {
                way.1
                    .spare
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clear();
                // Whoever holds it is opening a new one.
                if let Ok(mut many) = way.1.many.try_lock() {
                    *many = None;
                }
            }
            Way::System { servers, .. } => servers.forget(),
            _ => {}
        }
    }

    /// Asks. Waits no longer than a server may take.
    pub fn ask<'a>(
        &'a self,
        tunnel: &'a Arc<Tunnel>,
        question: &'a Message,
    ) -> Asking<'a, Message> {
        let asked = async move {
            // No server knows these, and none has to hear of them.
            if system::knows_network() && system::is_nearby(question.host()) {
                return system::ask_nearby(question).await;
            }
            if self.is_left_out(tunnel) {
                return Err("nobody can listen there".to_owned());
            }
            match &self.way {
                Way::Udp => self.over_udp(tunnel, question).await,
                Way::Tcp => self.over_tcp(tunnel, question).await,
                Way::Tls { client, spare } => {
                    self.over_tls(tunnel, client, spare.as_ref(), question)
                        .await
                }
                Way::Https(way) => self.over_https(tunnel, &way.0, &way.1, question).await,
                Way::System { servers, has_usual } => {
                    let mut all: Vec<_> = servers.all().iter().map(|ip| plain(ip)).collect();
                    if all.is_empty() && *has_usual {
                        all = USUAL.iter().map(|address| plain_at(address)).collect();
                    } else if all.is_empty() && system::knows_network() {
                        let others = self.others(tunnel);
                        if others.is_empty() {
                            return Err("nobody knows the servers of this network".to_owned());
                        }
                        let asked = others.into_iter().map(|one| {
                            let (tunnel, question) = (Arc::clone(tunnel), question.clone());
                            async move { one.ask(&tunnel, &question).await }
                        });
                        return first_of(asked).await;
                    }
                    let asked = all.into_iter().map(|one| {
                        let (tunnel, question) = (Arc::clone(tunnel), question.clone());
                        async move { one.ask(&tunnel, &question).await }
                    });
                    first_of(asked).await
                }
                Way::Code(_) => self.fixed(question).ok_or_else(String::new),
                Way::Missing(what) => Err(format!("{what} is not supported yet")),
            }
        };
        // To find a server may take another one, so that this comes back here.
        Box::pin(async move {
            let answer = timeout(PATIENCE, asked).await;
            answer.unwrap_or_else(|_| Err("context deadline exceeded".to_owned()))
        })
    }

    /// The other servers of the profile, which are asked while nobody knows those of the network in use.
    fn others(&self, tunnel: &Tunnel) -> Vec<Arc<Server>> {
        let names = &tunnel.names;
        let can_answer = |one: &Arc<Server>| {
            let other = &one.connector;
            let is_able = !matches!(other.way, Way::System { .. } | Way::Missing(_));
            is_able && !other.is_left_out(tunnel)
        };
        // Where others stand beside it they are asked already.
        let (mut stands, mut is_alone, mut is_for_proxies) = (false, false, false);
        for resolver in [&names.usual, &names.proxies, &names.direct, &names.finder] {
            for group in resolver.iter().flat_map(|resolver| resolver.groups()) {
                if group.iter().any(|one| std::ptr::eq(&*one.connector, self)) {
                    stands = true;
                    is_alone |= !group.iter().any(can_answer);
                    // Without servers of their own the names of proxies are found as any other.
                    is_for_proxies |= std::ptr::eq(resolver, &names.proxies)
                        || names.proxies.is_none() && std::ptr::eq(resolver, &names.usual);
                }
            }
        }
        if stands && !is_alone {
            return Vec::new();
        }
        let usual = names.usual.as_ref();
        let groups = [
            usual.map(|usual| &usual.servers),
            usual.and_then(|usual| Some(&usual.fallback.as_ref()?.servers)),
            names.finder.as_ref().map(|finder| &finder.servers),
        ];
        // To find a server by its name, or through a proxy, may have led here and would do so again.
        let can_be_asked = |one: &Arc<Server>| {
            let other = &one.connector;
            let is_direct = other.server.proxy.is_empty();
            let has_address = other.host().is_some_and(|host| own_ip(host).is_some());
            // One with a fixed answer is not asked at all.
            matches!(other.way, Way::Code(_))
                || can_answer(one)
                    && (self.finder.is_some() || is_direct && has_address)
                    && (is_direct || !is_for_proxies)
        };
        for group in groups.into_iter().flatten() {
            let mut others = group.clone();
            others.retain(can_be_asked);
            if !others.is_empty() {
                return others;
            }
        }
        Vec::new()
    }

    async fn stream(&self, tunnel: &Arc<Tunnel>, address: &str) -> Result<BoxStream, String> {
        let (host, port) = host_and_port(address);
        let finder = self.finder.as_ref();
        let opened = tunnel.open_for_dns(host, port, &self.server.proxy, finder);
        opened.await.map_err(|why| why.why)
    }

    async fn over_udp(&self, tunnel: &Arc<Tunnel>, question: &Message) -> Result<Message, String> {
        let (host, port) = host_and_port(&self.server.address);
        let finder = self.finder.as_ref();
        let opened = tunnel.packets_for_dns(host, port, &self.server.proxy, finder);
        let (packets, to) = opened.await.map_err(|why| why.why)?;
        let asked = question.write().map_err(|why| why.0.to_owned())?;
        let shown = |why: std::io::Error| crate::socket::say(&why);
        packets.send(&asked, to).await.map_err(shown)?;
        // The client may have said that it takes more than is usual.
        let mut room = vec![0; question.room().max(4096)];
        let answer = loop {
            let (length, from) = packets.receive(&mut room).await.map_err(shown)?;
            // Someone else, or an answer to an older question.
            if from != to || length < 2 || room[..2] != asked[..2] {
                continue;
            }
            break &room[..length];
        };
        // It may be cut anywhere, so that the rest makes no sense.
        let is_cut_short = answer.get(2).is_some_and(|bits| bits & 2 != 0);
        let answer = Message::read(answer).map_err(|why| why.0.to_owned());
        if is_cut_short {
            tunnel.log.debug(|| {
                let (to, name) = (&self.server.address, question.host());
                format!("[DNS] Truncated reply from {to} for {name} over UDP, retrying over TCP")
            });
            return self.over_tcp(tunnel, question).await;
        }
        answer
    }

    async fn over_tcp(&self, tunnel: &Arc<Tunnel>, question: &Message) -> Result<Message, String> {
        let mut stream = self.stream(tunnel, &self.server.address).await?;
        exchange(&mut stream, question).await
    }

    async fn over_tls(
        &self,
        tunnel: &Arc<Tunnel>,
        client: &Client,
        spare: Option<&Spare<TlsStream<BoxStream>>>,
        question: &Message,
    ) -> Result<Message, String> {
        loop {
            let old = spare.and_then(take);
            let is_old = old.is_some();
            let mut stream = match old {
                Some(stream) => stream,
                None => {
                    let stream = self.stream(tunnel, &self.server.address).await?;
                    let (host, _) = host_and_port(&self.server.address);
                    let greeted = client.connect(host, stream).await;
                    greeted.map_err(|why| why.to_string())?
                }
            };
            match exchange(&mut stream, question).await {
                Ok(answer) => {
                    if let Some(spare) = spare {
                        keep(spare, stream);
                    }
                    return Ok(answer);
                }
                // The server may have closed it long ago.
                Err(_) if is_old => {}
                Err(why) => return Err(why),
            }
        }
    }

    async fn over_https(
        &self,
        tunnel: &Arc<Tunnel>,
        url: &Url,
        links: &Links,
        question: &Message,
    ) -> Result<Message, String> {
        // The same question is then the same request, which others may keep the answer to.
        let asked = Message {
            id: 0,
            ..question.clone()
        };
        let asked = asked.write().map_err(|why| why.0.to_owned())?;
        let mut url = url.clone();
        url.query = format!("dns={}", base64::encode_for_url(&asked));
        let request = Request {
            method: "GET",
            url: &url,
            fields: vec![("Accept".to_owned(), b"application/dns-message".to_vec())],
        };
        let mut tries = 0..SPARE;
        // Whatever it answers, it would only say the same again.
        let answer = loop {
            let (link, is_old) = self.any_link(tunnel, &url, links).await?;
            match self.answer(link, &request, links).await {
                Ok(answer) => break answer,
                // The server may have closed it long ago.
                Err(_) if is_old && tries.next().is_some() => {}
                Err(why) => return Err(why),
            }
        };
        let shown = &self.server.address;
        if answer.status != 200 {
            let status = answer.status;
            return Err(format!("expected status 200, got {status} from {shown}"));
        }
        let answer = Message::read(&answer.body)
            .map_err(|why| format!("unpacking response from {shown}: {}", why.0))?;
        Ok(Message {
            id: question.id,
            ..answer
        })
    }

    /// Finds a connection for a request, or opens one. Tells whether it was there before.
    async fn any_link(
        &self,
        tunnel: &Arc<Tunnel>,
        url: &Url,
        links: &Links,
    ) -> Result<(Link, bool), String> {
        if let Some(link) = take(&links.spare) {
            return Ok((link, true));
        }
        let shown = |why: std::io::Error| format!("requesting {}: {why}", self.server.address);
        let Some(client) = &links.client else {
            let stream = self.stream(tunnel, &url.host).await?;
            return Ok((Link::new(stream, false).await.map_err(shown)?, false));
        };
        // Others wait here, as they may all share the one that is opened.
        let mut many = links.many.lock().await;
        if links.is_doubtful.swap(false, Ordering::Relaxed) {
            *many = None;
        }
        if let Some(sender) = &*many {
            return Ok((Link::Many(sender.clone()), true));
        }
        let stream = self.stream(tunnel, &url.host).await?;
        let stream = client.connect(url.name(), stream).await.map_err(shown)?;
        let speaks_h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
        let link = Link::new(Box::new(stream), speaks_h2)
            .await
            .map_err(shown)?;
        if let Link::Many(sender) = &link {
            *many = Some(sender.clone());
        }
        Ok((link, false))
    }

    async fn answer(
        &self,
        mut link: Link,
        request: &Request<'_>,
        links: &Links,
    ) -> Result<Answer, String> {
        let url = &self.server.address;
        let waiting = matches!(link, Link::Many(_)).then(|| Waiting(links, Instant::now()));
        let asked = link.ask(request, 1 << 20).await;
        if let Some(waiting) = waiting {
            // There was an answer, or an error that tells the same.
            std::mem::forget(waiting);
        }
        let (answer, stays) = match asked {
            Ok(answer) => answer,
            Err(why) => {
                if matches!(link, Link::Many(_)) {
                    *links.many.lock().await = None;
                }
                return Err(format!("requesting {url}: {why}"));
            }
        };
        if stays && matches!(link, Link::One(_)) {
            keep(&links.spare, link);
        }
        Ok(answer)
    }
}

impl Resolver {
    /// The servers that are asked together.
    fn groups(&self) -> Vec<&[Arc<Server>]> {
        let policy = self.policy.iter().flat_map(|part| match part {
            Part::Patterns(tree) => tree.values(),
            Part::List(_, servers) => vec![servers],
        });
        let fallback = self.fallback.iter().map(|fallback| &*fallback.servers);
        (policy.map(|servers| &**servers))
            .chain([&*self.servers])
            .chain(fallback)
            .collect()
    }
}

/// The way to a server of the system.
fn plain(ip: &str) -> Connector {
    plain_at(&if ip.contains(':') {
        format!("[{ip}]:53")
    } else {
        format!("{ip}:53")
    })
}

fn plain_at(address: &str) -> Connector {
    Connector {
        server: NameServer {
            transport: Transport::Udp,
            address: address.to_owned(),
            proxy: String::new(),
            params: std::collections::BTreeMap::new(),
            prefer_h3: false,
        },
        way: Way::Udp,
        finder: None,
        is_absent: false,
        was_told: AtomicBool::new(false),
    }
}

/// Asks over a stream, where every message has its length in front.
async fn exchange<S>(stream: &mut S, question: &Message) -> Result<Message, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let asked = question.write().map_err(|why| why.0.to_owned())?;
    let length = u16::try_from(asked.len()).map_err(|_| "message too large".to_owned())?;
    let shown = |why: std::io::Error| why.to_string();
    stream
        .write_all(&[&length.to_be_bytes()[..], &asked].concat())
        .await
        .map_err(shown)?;
    stream.flush().await.map_err(shown)?;
    let length = stream.read_u16().await.map_err(shown)?;
    let mut answer = vec![0; usize::from(length)];
    stream.read_exact(&mut answer).await.map_err(shown)?;
    let answer = Message::read(&answer).map_err(|why| why.0.to_owned())?;
    if answer.id != question.id {
        return Err("dns: id mismatch".to_owned());
    }
    Ok(answer)
}

/// A server as one line of a profile has it: how it is reached, and what is changed in questions and answers.
#[derive(Debug)]
pub struct Server {
    pub connector: Arc<Connector>,
    /// The kinds of records that it is not asked for.
    left_out: Vec<u16>,
    /// The network it is told that the question comes from, and whether that goes before what the client says.
    subnet: Option<(IpAddr, u8, bool)>,
}

impl Server {
    pub fn new(connector: Arc<Connector>, server: &NameServer) -> Self {
        let get = |name: &str| server.params.get(name).map_or("", String::as_str);
        let mut left_out: Vec<u16> = (server.params.iter())
            .filter(|(_, value)| *value == "true")
            .filter_map(|(name, _)| match &**name {
                "disable-ipv4" => Some(A),
                "disable-ipv6" => Some(AAAA),
                name => name.strip_prefix("disable-qtype-")?.parse().ok(),
            })
            .collect();
        left_out.retain(|kind| super::shown::is_known(*kind));
        let ecs = get("ecs");
        let network = crate::net::prefix(ecs).ok().or_else(|| {
            let ip = crate::net::address(ecs).ok()?.ip;
            Some((ip, if ip.is_ipv4() { 32 } else { 128 }))
        });
        Self {
            connector,
            left_out,
            subnet: network.map(|(ip, bits)| (ip, bits, get("ecs-override") == "true")),
        }
    }

    /// Asks.
    pub async fn ask(&self, tunnel: &Arc<Tunnel>, question: &Message) -> Result<Message, String> {
        let is_left_out = |kind: u16| self.left_out.contains(&kind);
        if question
            .questions
            .iter()
            .any(|asked| is_left_out(asked.kind))
        {
            return Ok(Message::nothing_for(question));
        }
        let with_subnet = self.subnet.map(|(ip, bits, always)| {
            let mut question = question.clone();
            tell_subnet(&mut question, (ip, bits), always);
            question
        });
        let question = with_subnet.as_ref().unwrap_or(question);
        let mut answer = self.connector.ask(tunnel, question).await?;
        if !self.left_out.is_empty() {
            for records in answer.sections() {
                records.retain(|record| !is_left_out(record.kind));
            }
        }
        Ok(answer)
    }
}

/// Says in a question which network it comes from.
fn tell_subnet(question: &mut Message, (ip, bits): (IpAddr, u8), always: bool) {
    const SUBNET: u16 = 8;
    let own = question.extras.iter().position(|record| record.kind == OPT);
    let at = own.unwrap_or_else(|| {
        question.extras.push(Record {
            name: ".".to_owned(),
            kind: OPT,
            class: 0,
            ttl: 0,
            data: Vec::new(),
        });
        question.extras.len() - 1
    });
    let record = &mut question.extras[at];
    let bytes: Vec<u8> = (record.data.iter())
        .flat_map(|piece| match piece {
            Piece::Bytes(bytes) => bytes.clone(),
            Piece::Name(_) => Vec::new(),
        })
        .collect();
    // The options that are there, each with its number and length in front.
    let (mut out, mut rest) = (Vec::new(), bytes.as_slice());
    while let [n1, n0, l1, l0, more @ ..] = rest {
        let length = usize::from(u16::from_be_bytes([*l1, *l0])).min(more.len());
        if u16::from_be_bytes([*n1, *n0]) == SUBNET {
            if !always {
                return;
            }
        } else {
            out.extend(&rest[..4 + length]);
        }
        rest = &more[length..];
    }
    let (family, octets) = match ip {
        IpAddr::V4(ip) => (1_u16, ip.octets().to_vec()),
        IpAddr::V6(ip) => (2, ip.octets().to_vec()),
    };
    // Only the bytes of the network are said, and the rest of the last one is zero.
    let mut octets = octets[..usize::from(bits).div_ceil(8)].to_vec();
    if let (Some(last), left @ 1..) = (octets.last_mut(), bits % 8) {
        *last &= 0xff << (8 - left);
    }
    let length = (4 + octets.len()) as u16;
    for value in [SUBNET, length, family] {
        out.extend(value.to_be_bytes());
    }
    out.extend([bits, 0]);
    out.extend(octets);
    record.data = vec![Piece::Bytes(out)];
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::{Arc, Mutex, PoisonError};

    use tokio::net::UdpSocket;

    use super::{Message, Piece, Record, is_heard_at, tell_subnet};
    use crate::config::raw::Profile;
    use crate::config::{Config, IpVersion, Surroundings};
    use crate::dns::Whose;
    use crate::dns::message::A;
    use crate::dns::system::{Pretended, hand_over_in};
    use crate::tunnel::Hub;

    type Asked = Arc<Mutex<Vec<String>>>;

    /// A server that answers every question with one address. Gives its port, and the names that it was asked for.
    async fn server(ip: [u8; 4]) -> (u16, Asked) {
        let socket = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let (port, asked) = (socket.local_addr().unwrap().port(), Asked::default());
        let notes = Arc::clone(&asked);
        tokio::spawn(async move {
            let mut room = [0; 4096];
            loop {
                let (length, from) = socket.recv_from(&mut room).await.unwrap();
                let question = Message::read(&room[..length]).unwrap();
                notes.lock().unwrap().push(question.host().to_owned());
                let mut answer = Message::nothing_for(&question);
                let name = &question.questions[0].name;
                answer.answers.push(Record::address(name, ip.into(), 60));
                let answer = answer.write().unwrap();
                socket.send_to(&answer, from).await.unwrap();
            }
        });
        (port, asked)
    }

    fn hub(text: &str) -> Hub {
        let text = format!("ipv6: false\ndns: {{enable: true, use-system-hosts: false, {text}}}");
        let profile = Profile::read(text.as_bytes()).unwrap();
        Hub::new(Config::new(profile, &Surroundings::default()).unwrap()).unwrap()
    }

    async fn find(hub: &Hub, whose: Whose, name: &str) -> Result<Vec<IpAddr>, String> {
        let tunnel = hub.now();
        let found = tunnel.names.find(&tunnel, whose, name, IpVersion::Dual);
        found.await.map_err(|why| why.why)
    }

    fn asked(asked: &Asked) -> Vec<String> {
        std::mem::take(&mut *asked.lock().unwrap_or_else(PoisonError::into_inner))
    }

    #[tokio::test]
    async fn a_system_without_servers_gives_way() {
        let pretended = Pretended::start(false);
        let (port, usual) = server([192, 0, 2, 1]).await;
        let (spare, last) = server([192, 0, 2, 2]).await;
        let found = Ok(vec![IpAddr::from([192, 0, 2, 1])]);
        let all = format!(
            "nameserver: ['127.0.0.1:{port}'], default-nameserver: ['127.0.0.1:{spare}'], nameserver-policy: {{'+.near.example': system}}, direct-nameserver: ['dhcp://en0']"
        );
        let hub = hub(&all);
        // The names of the policy and of direct connections have the system alone.
        assert_eq!(find(&hub, Whose::Any, "a.near.example").await, found);
        assert_eq!(find(&hub, Whose::Direct, "b.example").await, found);
        assert_eq!(asked(&usual), ["a.near.example", "b.example"]);
        assert!(asked(&last).is_empty());
        // Once its servers are known it is asked itself. Nothing listens there.
        hand_over_in(&pretended, "pdp_ip0", "127.0.0.9");
        assert!(find(&hub, Whose::Any, "c.near.example").await.is_err());
        assert!(asked(&usual).is_empty());
    }

    #[tokio::test]
    async fn the_last_to_be_asked_are_those_that_find_servers() {
        let _pretended = Pretended::start(false);
        let (port, last) = server([192, 0, 2, 2]).await;
        let hub = hub(&format!(
            "nameserver: [system], default-nameserver: [system, '127.0.0.1:{port}']"
        ));
        let found = Ok(vec![IpAddr::from([192, 0, 2, 2])]);
        assert_eq!(find(&hub, Whose::Any, "a.example").await, found);
        assert_eq!(asked(&last), ["a.example"]);
    }

    #[tokio::test]
    async fn a_server_beside_the_system_is_asked_once() {
        let _pretended = Pretended::start(false);
        let (port, usual) = server([192, 0, 2, 1]).await;
        let (own, policy) = server([192, 0, 2, 3]).await;
        let hub = hub(&format!(
            "nameserver: [system, '127.0.0.1:{port}'], nameserver-policy: {{'+.near.example': [system, '127.0.0.1:{own}']}}"
        ));
        assert!(find(&hub, Whose::Any, "a.example").await.is_ok());
        // A second question would be there by now.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(asked(&usual), ["a.example"]);
        assert!(asked(&policy).is_empty());
    }

    #[tokio::test]
    async fn the_fallback_goes_before_those_that_find_servers() {
        let _pretended = Pretended::start(false);
        let (port, fallback) = server([192, 0, 2, 1]).await;
        let (spare, last) = server([192, 0, 2, 2]).await;
        let hub = hub(&format!(
            "nameserver: [system], fallback: ['127.0.0.1:{port}'], fallback-filter: {{geoip: false}}, default-nameserver: ['127.0.0.1:{spare}'], nameserver-policy: {{'+.near.example': system}}"
        ));
        assert!(find(&hub, Whose::Any, "a.near.example").await.is_ok());
        assert_eq!(asked(&fallback), ["a.near.example"]);
        assert!(asked(&last).is_empty());
    }

    /// The way through a proxy begins with the name of the proxy.
    #[tokio::test]
    async fn names_of_proxies_are_not_asked_through_proxies() {
        let _pretended = Pretended::start(false);
        let (port, behind) = server([192, 0, 2, 1]).await;
        let (spare, last) = server([192, 0, 2, 2]).await;
        let hub = hub(&format!(
            "nameserver: ['127.0.0.1:{port}#GLOBAL'], default-nameserver: ['127.0.0.1:{spare}'], proxy-server-nameserver: [system]"
        ));
        assert!(find(&hub, Whose::Proxy, "a.example").await.is_ok());
        assert!(asked(&behind).is_empty());
        assert_eq!(asked(&last), ["a.example"]);
    }

    #[tokio::test]
    async fn to_give_way_leaves_out_who_cannot_be_there() {
        let _pretended = Pretended::start(true);
        let (port, own) = server([192, 0, 2, 1]).await;
        let (other, absent) = server([192, 0, 2, 2]).await;
        let hub = hub(&format!(
            "listen: '127.0.0.1:{port}', nameserver: ['127.0.0.1:{other}'], default-nameserver: ['127.0.0.1:{port}'], nameserver-policy: {{'+.near.example': system, '+.safe.example': 'tls://127.0.0.1:{port}'}}"
        ));
        assert!(find(&hub, Whose::Any, "a.near.example").await.is_ok());
        assert_eq!(asked(&own), ["a.near.example"]);
        assert!(asked(&absent).is_empty());
        // The core does not speak this there.
        let why = find(&hub, Whose::Any, "a.safe.example").await.unwrap_err();
        assert!(why.contains("nobody can listen there"), "{why}");
    }

    /// The names of proxies are found as any other if the profile has no servers for them.
    #[tokio::test]
    async fn a_proxy_in_the_policy_is_not_found_through_itself() {
        let _pretended = Pretended::start(false);
        let (port, behind) = server([192, 0, 2, 1]).await;
        let (spare, last) = server([192, 0, 2, 2]).await;
        let hub = hub(&format!(
            "nameserver: ['127.0.0.1:{port}#GLOBAL'], default-nameserver: ['127.0.0.1:{spare}'], nameserver-policy: {{'proxy.example': system}}"
        ));
        assert!(find(&hub, Whose::Proxy, "proxy.example").await.is_ok());
        assert!(asked(&behind).is_empty());
        assert_eq!(asked(&last), ["proxy.example"]);
    }

    #[tokio::test]
    async fn to_give_way_to_a_fixed_answer_gives_it() {
        let _pretended = Pretended::start(false);
        let hub = hub(
            "nameserver: ['rcode://name_error'], nameserver-policy: {'+.near.example': system}",
        );
        let tunnel = hub.now();
        let usual = tunnel.names.usual.as_ref().unwrap();
        let question = Message::question("a.near.example", A);
        let answer = usual.ask(&tunnel, &question).await.unwrap();
        assert!(answer.is_response);
        assert_eq!((answer.id, answer.code), (question.id, 3));
    }

    /// Neither stands beside the system, nor can the system give way to it.
    #[tokio::test]
    async fn who_cannot_answer_does_not_count() {
        let _pretended = Pretended::start(true);
        let (port, _) = server([192, 0, 2, 1]).await;
        let (other, absent) = server([192, 0, 2, 2]).await;
        for unable in [format!("127.0.0.1:{other}"), "quic://192.0.2.53".to_owned()] {
            for (usual, policy) in [
                (format!("system, '{unable}'"), &*unable),
                (format!("'{unable}'"), "system"),
            ] {
                let hub = hub(&format!(
                    "listen: '127.0.0.1:{port}', nameserver: [{usual}], default-nameserver: ['127.0.0.1:{port}'], nameserver-policy: {{'+.near.example': '{policy}'}}"
                ));
                let name = if policy == "system" {
                    "a.near.example"
                } else {
                    "a.example"
                };
                let found = find(&hub, Whose::Any, name).await;
                assert!(found.is_ok(), "{usual} {policy}: {found:?}");
            }
        }
        assert!(asked(&absent).is_empty());
    }

    /// The server of names is found by its name, which the system alone is asked for, which gives way to that server.
    #[tokio::test]
    async fn to_give_way_does_not_go_round() {
        let _pretended = Pretended::start(false);
        let hub = hub("nameserver: ['udp://names.example'], default-nameserver: [system]");
        let found = find(&hub, Whose::Any, "a.example");
        let found = tokio::time::timeout(std::time::Duration::from_secs(2), found).await;
        let why = found.expect("an end").unwrap_err();
        assert!(why.contains("nobody knows the servers"), "{why}");
    }

    #[tokio::test]
    async fn names_of_nearby_reach_no_server() {
        let _pretended = Pretended::start(false);
        let (port, usual) = server([192, 0, 2, 1]).await;
        let hub = hub(&format!("nameserver: ['127.0.0.1:{port}']"));
        let found = find(&hub, Whose::Any, "No-Such-Thing.local").await;
        assert!(found.is_err(), "{found:?}");
        assert!(asked(&usual).is_empty());
        assert!(find(&hub, Whose::Any, "local.example").await.is_ok());
        assert_eq!(asked(&usual), ["local.example"]);
    }

    #[cfg(not(target_vendor = "apple"))]
    #[tokio::test]
    async fn other_systems_ask_servers_for_all_names() {
        let (port, usual) = server([192, 0, 2, 1]).await;
        let hub = hub(&format!(
            "nameserver: ['127.0.0.1:{port}'], direct-nameserver: ['dhcp://en0']"
        ));
        assert!(find(&hub, Whose::Any, "thing.local").await.is_ok());
        assert_eq!(asked(&usual), ["thing.local"]);
        let why = find(&hub, Whose::Direct, "a.example").await.unwrap_err();
        assert!(why.contains("DNS by DHCP is not supported yet"), "{why}");
    }

    #[tokio::test]
    async fn a_phone_has_nobody_beside_the_core() {
        let _pretended = Pretended::start(true);
        let (port, own) = server([192, 0, 2, 1]).await;
        let (other, absent) = server([192, 0, 2, 2]).await;
        let hub = hub(&format!(
            "listen: ':{port}', nameserver: ['127.0.0.1:{other}', '127.0.0.1:{port}'], nameserver-policy: {{'+.near.example': 'tcp://localhost:{other}', '+.far.example': '127.0.0.1:{other}#GLOBAL'}}"
        ));
        let mut log = hub.now().log.listen();
        let mut told = || -> Vec<String> {
            let lines = std::iter::from_fn(|| log.try_recv().ok());
            let lines = lines.map(|line| line.text);
            lines.filter(|text| text.contains("left out")).collect()
        };
        // The core hears itself.
        for name in ["a.example", "b.example"] {
            assert!(find(&hub, Whose::Any, name).await.is_ok());
        }
        assert_eq!(asked(&own), ["a.example", "b.example"]);
        assert!(asked(&absent).is_empty());
        let line =
            "[DNS] udp://127.0.0.1:OTHER is left out: nothing else can listen on this device";
        assert_eq!(told(), [line.replace("OTHER", &other.to_string())]);
        let why = find(&hub, Whose::Any, "a.near.example").await.unwrap_err();
        assert!(why.contains("nobody can listen there"), "{why}");
        // Behind a proxy it is another machine.
        let _ = find(&hub, Whose::Any, "a.far.example").await;
        assert_eq!(told().len(), 1);
        assert_eq!(asked(&absent), ["a.far.example"]);
    }

    #[test]
    fn the_core_is_heard_where_it_listens() {
        for (listen, address, is_heard) in [
            (":53", "127.0.0.1:53", true),
            ("0.0.0.0:53", "localhost:53", true),
            ("[::]:53", "[::1]:53", true),
            ("127.0.0.1:53", "127.0.0.1:53", true),
            ("localhost:53", "127.0.0.1:53", true),
            ("127.0.0.1:53", "127.0.0.2:53", false),
            ("192.0.2.1:53", "127.0.0.1:53", false),
            (":53", "127.0.0.1:54", false),
            ("", "127.0.0.1:53", false),
            (":0", "127.0.0.1:0", false),
        ] {
            assert_eq!(is_heard_at(listen, address), is_heard, "{listen} {address}");
        }
    }

    /// Asks the system that this runs on.
    #[cfg(target_vendor = "apple")]
    #[tokio::test]
    async fn the_system_finds_this_machine_nearby() {
        let (port, usual) = server([192, 0, 2, 1]).await;
        let hub = hub(&format!("nameserver: ['127.0.0.1:{port}']"));
        let mut name = std::process::Command::new("scutil");
        let name = name.args(["--get", "LocalHostName"]).output().unwrap();
        let name = String::from_utf8(name.stdout).unwrap();
        let found = find(&hub, Whose::Any, &format!("{}.local", name.trim())).await;
        assert!(asked(&usual).is_empty());
        let found = found.unwrap();
        assert!(!found.is_empty() && !found.contains(&[192, 0, 2, 1].into()));
    }

    #[test]
    fn a_question_tells_its_network() {
        let mut question = Message::question("example.com", A);
        tell_subnet(&mut question, ([192, 0, 2, 255].into(), 25), false);
        let told = |question: &Message| match &question.extras[0].data[..] {
            [Piece::Bytes(bytes)] => bytes.clone(),
            _ => panic!("no bytes"),
        };
        assert_eq!(told(&question), [0, 8, 0, 8, 0, 1, 25, 0, 192, 0, 2, 128]);
        tell_subnet(&mut question, ([198, 51, 100, 0].into(), 24), false);
        assert_eq!(told(&question)[8], 192);
        tell_subnet(&mut question, ([198, 51, 100, 0].into(), 24), true);
        assert_eq!(told(&question), [0, 8, 0, 7, 0, 1, 24, 0, 198, 51, 100]);
        assert_eq!(question.extras.len(), 1);
    }
}
