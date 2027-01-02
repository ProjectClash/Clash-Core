//! Answers questions of clients.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::timeout;

use super::message::{A, AAAA, CNAME, HTTPS, Message, OPT, Record, SERVER_FAILURE, SUCCESS, SVCB};
use super::{Told, Whose, lock};
use crate::config::HostValue;
use crate::tunnel::{Hub, Latest, Tunnel};

/// How long an address of `hosts` is good for.
const HOSTS_TTL: u32 = 10;
/// How long a client may say nothing.
const IDLE: Duration = Duration::from_secs(8);
/// How much fits in a packet everywhere.
const SAFE_SIZE: u16 = 1232;

/// Answers a question as the profile says.
///
/// # Errors
/// Returns why there is no answer.
pub async fn answer(tunnel: &Arc<Tunnel>, question: &Message) -> Result<Message, String> {
    if question.questions.is_empty() {
        return Err("at least one question is required".to_owned());
    }
    if tunnel.names.usual.is_none() {
        return Err("ServeMsg error: dns is disabled".to_owned());
    }
    let mut answer = from_hosts(tunnel, question).await?;
    // Both ends tell each other what they can do. What a server told us is not for the client.
    if let (Some(own), None) = (question.extension(), answer.extension()) {
        answer.extras.push(Record {
            name: ".".to_owned(),
            kind: OPT,
            class: SAFE_SIZE,
            ttl: own.ttl & 0x8000,
            data: Vec::new(),
        });
    }
    Ok(answer)
}

/// Looks into `hosts` first.
async fn from_hosts(tunnel: &Arc<Tunnel>, question: &Message) -> Result<Message, String> {
    let config = tunnel.config();
    let asked = &question.questions[0];
    if !config.profile.dns.use_hosts || !asked.is_for_address() {
        return made_up(tunnel, question).await;
    }
    let host = asked.host();
    // Follows names to the last one, or to the addresses.
    let steps = if asked.kind == CNAME { 1 } else { usize::MAX };
    let names = (config.hosts.follow(host).take(steps)).filter_map(|value| match value {
        HostValue::Name(next) => Some(next.clone()),
        HostValue::Addresses(_) => None,
    });
    let last = names.last();
    let mut answer = question.clone();
    let done = |mut answer: Message| {
        answer.answer_to(question, SUCCESS);
        answer.is_authoritative = true;
        answer.recursion_available = true;
        answer
    };
    if asked.kind == CNAME {
        let Some(next) = last else {
            return made_up(tunnel, question).await;
        };
        answer
            .answers
            .push(Record::alias(&asked.name, format!("{next}."), HOSTS_TTL));
        return Ok(done(answer));
    }
    if let Some(all) = tunnel.names.in_hosts(config, host) {
        for ip in all
            .into_iter()
            .filter(|ip| ip.is_ipv4() == (asked.kind == A))
        {
            answer
                .answers
                .push(Record::address(&asked.name, ip, HOSTS_TTL));
            if let Some(told) = &tunnel.names.told {
                told.remember(ip, host);
            }
        }
        return Ok(done(answer));
    }
    let Some(next) = last else {
        return made_up(tunnel, question).await;
    };
    // The other name is asked for, and the client learns that the first one stands for it.
    let mut other = question.clone();
    other.questions[0].name = format!("{next}.");
    let mut answer = made_up(tunnel, &other).await?;
    answer.id = question.id;
    answer.questions = question.questions.clone();
    answer
        .answers
        .insert(0, Record::alias(&asked.name, format!("{next}."), HOSTS_TTL));
    Ok(answer)
}

/// Makes up an address in `fake-ip` mode.
async fn made_up(tunnel: &Arc<Tunnel>, question: &Message) -> Result<Message, String> {
    let config = tunnel.config();
    let asked = &question.questions[0];
    let host = asked.host();
    let Some(told) = &tunnel.names.told else {
        return from_servers(tunnel, question).await;
    };
    let is_fake = config.profile.dns.enhanced_mode == crate::config::raw::DnsMode::FakeIp;
    if !is_fake {
        return noted(tunnel, told, question).await;
    }
    let noted = async || {
        if config.profile.dns.fake_ip_disable_mapping {
            from_servers(tunnel, question).await
        } else {
            noted(tunnel, told, question).await
        }
    };
    if config.dns.real_ip.has(host, &config.lists) {
        return noted().await;
    }
    let pool = match asked.kind {
        A => &told.v4,
        AAAA => &told.v6,
        SVCB | HTTPS => &None,
        _ => return noted().await,
    };
    let Some(pool) = pool else {
        return Ok(Message::nothing_for(question));
    };
    let ip = lock(pool).address_for(host);
    let ttl = u32::try_from(config.profile.dns.fake_ip_ttl)
        .unwrap_or(1)
        .max(1);
    let mut answer = question.clone();
    answer.answers = vec![Record::address(&asked.name, ip, ttl)];
    answer.answer_to(question, SUCCESS);
    answer.is_authoritative = true;
    answer.recursion_available = true;
    Ok(answer)
}

/// Asks the servers, and notes which name each address belongs to.
async fn noted(tunnel: &Arc<Tunnel>, told: &Told, question: &Message) -> Result<Message, String> {
    let answer = from_servers(tunnel, question).await?;
    let asked = &question.questions[0];
    if asked.is_for_address() {
        for record in &answer.answers {
            if let Some(ip) = record.ip().filter(|ip| is_of_the_net(*ip)) {
                told.remember(ip, asked.host());
            }
        }
    }
    Ok(answer)
}

/// Whether many machines may be behind the same address, or this one alone.
fn is_of_the_net(ip: IpAddr) -> bool {
    let is_link_local = match ip {
        IpAddr::V4(ip) => ip.is_link_local() || ip.is_broadcast(),
        IpAddr::V6(ip) => ip.is_unicast_link_local(),
    };
    !(is_link_local || ip.is_unspecified() || ip.is_loopback() || ip.is_multicast())
}

async fn from_servers(tunnel: &Arc<Tunnel>, question: &Message) -> Result<Message, String> {
    let asked = &question.questions[0];
    if !tunnel.names.v6 && asked.kind == AAAA {
        return Ok(Message::nothing_for(question));
    }
    let resolver = tunnel.names.resolver(Whose::Any);
    let answer = resolver.ask(tunnel, question).await;
    let mut answer = answer.inspect_err(|why| {
        let (name, kind) = (&asked.name, super::shown::kind(asked.kind));
        tunnel
            .log
            .debug(|| format!("[DNS Server] Exchange ;{name}\tIN\t {kind} failed: {why}"));
    })?;
    let code = answer.code;
    answer.answer_to(question, code);
    answer.is_authoritative = true;
    Ok(answer)
}

/// Answers a packet. Gives nothing for one that is no question.
pub async fn answer_packet(tunnel: &Arc<Tunnel>, packet: &[u8], limit: usize) -> Option<Vec<u8>> {
    let question = Message::read(packet).ok()?;
    let limit = question.room().min(limit);
    respond(tunnel, &question).await.write_within(limit).ok()
}

async fn respond(tunnel: &Arc<Tunnel>, question: &Message) -> Message {
    answer(tunnel, question).await.unwrap_or_else(|_| {
        let mut failed = Message::default();
        failed.answer_to(question, SERVER_FAILURE);
        failed
    })
}

/// Answers what comes over a stream, one question after the other, until it ends or says nothing for so long.
pub async fn answer_stream<S>(latest: Latest, mut stream: S, idle: Option<Duration>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let idle = idle.unwrap_or(Duration::MAX);
    while let Ok(Ok(length)) = timeout(idle, stream.read_u16()).await {
        let mut packet = vec![0; usize::from(length)];
        if !matches!(
            timeout(idle, stream.read_exact(&mut packet)).await,
            Ok(Ok(_))
        ) {
            break;
        }
        let Some(tunnel) = latest.get() else { break };
        let answer = checked(&tunnel, &packet, usize::from(u16::MAX)).await;
        drop(tunnel);
        let Some(answer) = answer else {
            break;
        };
        let length = (answer.len() as u16).to_be_bytes();
        if stream
            .write_all(&[&length[..], &answer].concat())
            .await
            .is_err()
        {
            break;
        }
    }
}

/// Answers what a client of the DNS port sends. What is no question gets an error, and an answer gets nothing.
async fn checked(tunnel: &Arc<Tunnel>, packet: &[u8], limit: usize) -> Option<Vec<u8>> {
    const FORMAT_ERROR: u8 = 1;
    const NOT_IMPLEMENTED: u8 = 4;
    const NOTIFY: u8 = 4;
    let head = packet.get(..12)?;
    let bits = head[2];
    if bits & 0x80 != 0 {
        return None;
    }
    let opcode = bits >> 3 & 15;
    let count = |at: usize| u16::from_be_bytes([head[at], head[at + 1]]);
    let refuse = |code: u8, opcode: u8| {
        let refused = Message {
            id: count(0),
            is_response: true,
            opcode,
            code,
            recursion_desired: bits & 1 != 0,
            ..Message::default()
        };
        refused.write().ok()
    };
    if opcode != 0 && opcode != NOTIFY {
        return refuse(NOT_IMPLEMENTED, opcode);
    }
    if count(4) != 1 || count(6) > 1 || count(8) > 1 || count(10) > 2 {
        return refuse(FORMAT_ERROR, 0);
    }
    let Ok(question) = Message::read(packet) else {
        return refuse(FORMAT_ERROR, 0);
    };
    let limit = if limit < usize::from(u16::MAX) {
        question.room()
    } else {
        limit
    };
    respond(tunnel, &question).await.write_within(limit).ok()
}

/// Answers packets on a port.
pub async fn serve_packets(hub: Arc<Hub>, socket: UdpSocket) {
    let socket = Arc::new(socket);
    let mut buffer = vec![0; usize::from(u16::MAX)];
    let mut clients = JoinSet::new();
    loop {
        let received = tokio::select! {
            received = socket.recv_from(&mut buffer) => received,
            Some(_) = clients.join_next() => continue,
        };
        // An error is about an answer that nobody took.
        let Ok((length, from)) = received else {
            continue;
        };
        let (packet, socket, tunnel) = (buffer[..length].to_vec(), Arc::clone(&socket), hub.now());
        clients.spawn(async move {
            if let Some(answer) = checked(&tunnel, &packet, 0).await {
                // The client may be gone.
                let _ = socket.send_to(&answer, from).await;
            }
        });
    }
}

/// Answers streams on a port.
pub async fn serve_streams(hub: Arc<Hub>, listener: TcpListener) {
    let mut clients = JoinSet::new();
    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            Some(_) = clients.join_next() => continue,
        };
        match accepted {
            Ok((stream, _)) => {
                let latest = hub.now().latest.clone();
                clients.spawn(answer_stream(latest, stream, Some(IDLE)));
            }
            // No more files, for one. It passes, but not at once.
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::is_of_the_net;

    #[test]
    fn only_addresses_of_the_net_are_noted() {
        for (ip, wanted) in [
            ("192.0.2.1", true),
            ("10.0.0.1", true),
            ("127.0.0.1", false),
            ("0.0.0.0", false),
            ("169.254.1.1", false),
            ("224.0.0.1", false),
            ("255.255.255.255", false),
            ("2001:db8::1", true),
            ("fe80::1", false),
            ("::1", false),
            ("ff02::1", false),
        ] {
            assert_eq!(is_of_the_net(ip.parse().unwrap()), wanted, "{ip}");
        }
    }
}
