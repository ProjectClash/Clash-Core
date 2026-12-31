//! The ways out.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::Duration;

use tokio::net::TcpStream;

use crate::config::{Config, Group, Outbound, ProxyKind};
use crate::stream::{BoxStream, Holding, Nothing, Silent};
use crate::tunnel::{Session, address_in_hosts};

/// How long `REJECT-DROP` keeps a client waiting.
const DROP_TIME: Duration = Duration::from_secs(60);

/// Why there is no way to a target.
#[derive(Debug)]
pub struct Failure {
    pub why: String,
    /// Whether trying again is of no use.
    pub is_final: bool,
}

impl<T: Into<String>> From<T> for Failure {
    fn from(why: T) -> Self {
        Self {
            why: why.into(),
            is_final: false,
        }
    }
}

/// The member of a group that is in use.
pub fn selected<'a>(config: &'a Config, group: &'a Group) -> Option<&'a Outbound> {
    config.outbounds.members(group).into_iter().next()
}

/// Whether packets can go out this way.
pub fn takes_udp(outbound: &Outbound) -> bool {
    match outbound {
        Outbound::Proxy(proxy) => matches!(
            proxy.kind,
            ProxyKind::Direct | ProxyKind::Compatible | ProxyKind::Reject | ProxyKind::RejectDrop
        ),
        Outbound::Group(_) => false,
    }
}

/// Finds the addresses of a name.
pub async fn resolve(config: &Config, name: &str) -> Result<Vec<IpAddr>, Failure> {
    if let Ok(address) = crate::net::address(name) {
        return Ok(vec![address.ip]);
    }
    if let Some(ip) = address_in_hosts(config, name) {
        return Ok(vec![ip]);
    }
    let failed = |why: String| Failure::from(format!("dns resolve failed: {why}"));
    let found = tokio::net::lookup_host((name, 0))
        .await
        .map_err(|why| failed(why.to_string()))?;
    let mut seen = HashSet::new();
    let all: Vec<_> = found
        .map(|address| address.ip().to_canonical())
        .filter(|ip| (config.profile.ipv6 || ip.is_ipv4()) && seen.insert(*ip))
        .collect();
    if all.is_empty() {
        return Err(Failure {
            is_final: true,
            ..failed("couldn't find ip".to_owned())
        });
    }
    Ok(all)
}

/// The local ends of connections that went out directly. One that comes in again from there would go round forever.
static OWN: LazyLock<Mutex<HashSet<SocketAddr>>> = LazyLock::new(Mutex::default);

/// Notes a local end for as long as it is there.
struct Own(SocketAddr);

impl Own {
    fn new(local: SocketAddr) -> Self {
        let local = SocketAddr::new(local.ip().to_canonical(), local.port());
        OWN.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(local);
        Self(local)
    }
}

impl Drop for Own {
    fn drop(&mut self) {
        OWN.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.0);
    }
}

/// Opens a connection through an outbound.
pub async fn connect(
    config: &Config,
    outbound: &Outbound,
    session: &Session,
) -> Result<BoxStream, Failure> {
    let Outbound::Proxy(proxy) = outbound else {
        return Err(format!("{} has no member", outbound.name()).into());
    };
    match proxy.kind {
        ProxyKind::Direct | ProxyKind::Compatible => direct(config, session).await,
        ProxyKind::Reject | ProxyKind::PassRule | ProxyKind::Pass => Ok(Box::new(Nothing)),
        ProxyKind::RejectDrop => {
            // A client that is kept waiting does not ask again at once.
            Ok(Box::new(Silent(Box::pin(tokio::time::sleep(DROP_TIME)))))
        }
        kind => Err(Failure {
            why: format!("{} is not supported yet", kind.name()),
            is_final: true,
        }),
    }
}

async fn direct(config: &Config, session: &Session) -> Result<BoxStream, Failure> {
    let connection = &session.connection;
    if let Some(ip) = connection.src_ip {
        let source = SocketAddr::new(ip.to_canonical(), connection.src_port);
        if OWN
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&source)
        {
            return Err(Failure {
                why: format!("reject loopback connection to: {}", session.target()),
                is_final: true,
            });
        }
    }
    let all = match (&*connection.host, connection.dst_ip) {
        ("", Some(ip)) => vec![ip],
        (host, _) => resolve(config, host).await?,
    };
    let stream = dial(&all, connection.dst_port).await?;
    // It does not matter where this fails: then it is only not known as our own.
    let _ = stream.set_nodelay(true);
    let local = stream.local_addr().map_err(|why| why.to_string())?;
    Ok(Box::new(Holding(stream, Own::new(local))))
}

/// Tries IPv4 and IPv6 at once, and the addresses of each in their order. The first that answers wins.
pub async fn dial(all: &[IpAddr], port: u16) -> Result<TcpStream, Failure> {
    let one_kind = async |is_v4: bool| {
        let mut errors = Vec::new();
        for ip in all.iter().filter(|ip| ip.is_ipv4() == is_v4) {
            let address = SocketAddr::new(*ip, port);
            match TcpStream::connect(address).await {
                Ok(stream) => return Ok(stream),
                Err(why) => errors.push(format!("dial tcp {address}: {}", say(&why))),
            }
        }
        Err(errors)
    };
    let (v4, v6) = (one_kind(true), one_kind(false));
    tokio::pin!(v4, v6);
    let (first, is_v4) = tokio::select! {
        done = &mut v4 => (done, true),
        done = &mut v6 => (done, false),
    };
    let mut errors = match first {
        Ok(stream) => return Ok(stream),
        Err(errors) => errors,
    };
    let second = if is_v4 { v6.await } else { v4.await };
    match second {
        Ok(stream) => Ok(stream),
        Err(more) => {
            errors.extend(more);
            Err(errors.join("\n").into())
        }
    }
}

/// What the system says, in few words.
fn say(why: &std::io::Error) -> String {
    match why.kind() {
        std::io::ErrorKind::ConnectionRefused => "connect: connection refused".to_owned(),
        std::io::ErrorKind::NetworkUnreachable => "connect: network is unreachable".to_owned(),
        std::io::ErrorKind::HostUnreachable => "connect: no route to host".to_owned(),
        _ => why.to_string(),
    }
}
