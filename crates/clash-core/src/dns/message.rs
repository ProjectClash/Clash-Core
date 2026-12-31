//! DNS messages, as RFC 1035 has them on the wire.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const A: u16 = 1;
pub const CNAME: u16 = 5;
pub const TXT: u16 = 16;
pub const AAAA: u16 = 28;
pub const OPT: u16 = 41;
pub const SVCB: u16 = 64;
pub const HTTPS: u16 = 65;

pub const INTERNET: u16 = 1;

pub const SUCCESS: u8 = 0;
pub const SERVER_FAILURE: u8 = 2;
pub const REFUSED: u8 = 5;

/// How long a name may be on the wire.
const LONGEST_NAME: usize = 255;

/// What cannot be read or written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Broken(pub &'static str);

const CUT_SHORT: Broken = Broken("dns: buffer size too small");
const BAD_DATA: Broken = Broken("dns: bad rdata");
const LONG_NAME: Broken = Broken("dns: domain name exceeded 255 wire-format octets");

/// What is asked.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Question {
    /// The name, with a dot at its end. Bytes that are no letters are written as `\.` or `\123`.
    pub name: String,
    pub kind: u16,
    pub class: u16,
}

impl Question {
    /// The name without the dot at its end.
    pub fn host(&self) -> &str {
        self.name.trim_end_matches('.')
    }

    /// Whether it is about addresses.
    pub fn is_for_address(&self) -> bool {
        self.class == INTERNET && matches!(self.kind, A | AAAA | CNAME)
    }
}

/// A part of the data of a record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Piece {
    Bytes(Vec<u8>),
    Name(String),
}

/// One record of an answer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Record {
    pub name: String,
    pub kind: u16,
    pub class: u16,
    pub ttl: u32,
    pub data: Vec<Piece>,
}

impl Record {
    /// Makes one that holds an address.
    pub fn address(name: &str, ip: IpAddr, ttl: u32) -> Self {
        let (kind, bytes) = match ip {
            IpAddr::V4(ip) => (A, ip.octets().to_vec()),
            IpAddr::V6(ip) => (AAAA, ip.octets().to_vec()),
        };
        Self {
            name: name.to_owned(),
            kind,
            class: INTERNET,
            ttl,
            data: vec![Piece::Bytes(bytes)],
        }
    }

    /// Makes one that leads to another name.
    pub fn alias(name: &str, target: String, ttl: u32) -> Self {
        Self {
            name: name.to_owned(),
            kind: CNAME,
            class: INTERNET,
            ttl,
            data: vec![Piece::Name(target)],
        }
    }

    /// The address it holds.
    pub fn ip(&self) -> Option<IpAddr> {
        let [Piece::Bytes(bytes)] = self.data.as_slice() else {
            return None;
        };
        let ip = match self.kind {
            A => Ipv4Addr::from(<[u8; 4]>::try_from(bytes.as_slice()).ok()?).into(),
            AAAA => Ipv6Addr::from(<[u8; 16]>::try_from(bytes.as_slice()).ok()?).into(),
            _ => return None,
        };
        Some(IpAddr::to_canonical(&ip))
    }
}

/// A question or an answer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Message {
    pub id: u16,
    pub is_response: bool,
    pub opcode: u8,
    pub is_authoritative: bool,
    pub is_cut_short: bool,
    pub recursion_desired: bool,
    pub recursion_available: bool,
    pub zero: bool,
    pub is_authentic: bool,
    pub checking_disabled: bool,
    pub code: u8,
    pub questions: Vec<Question>,
    pub answers: Vec<Record>,
    pub authorities: Vec<Record>,
    pub extras: Vec<Record>,
}

/// What the data of a record is made of.
#[derive(Clone, Copy)]
enum Part {
    /// So many bytes.
    Fixed(usize),
    /// A name that others may point into.
    Name,
    /// A name that has to stand in full.
    FullName,
    /// A string with its length in front.
    Text,
}

/// The parts of a kind of record. What is behind them is taken as it is.
fn parts(kind: u16) -> &'static [Part] {
    use Part::{Fixed, FullName, Name, Text};
    match kind {
        // NS, MD, MF, CNAME, MB, MG, MR and PTR
        2..=5 | 7..=9 | 12 => &[Name],
        // SOA
        6 => &[Name, Name, Fixed(20)],
        // MINFO
        14 => &[Name, Name],
        // MX
        15 => &[Fixed(2), Name],
        // RP
        17 => &[FullName, FullName],
        // AFSDB, RT and KX
        18 | 21 | 36 => &[Fixed(2), FullName],
        // SIG and RRSIG
        24 | 46 => &[Fixed(18), FullName],
        // PX
        26 => &[Fixed(2), FullName, FullName],
        // NXT and NSEC
        30 | 47 => &[FullName],
        // SRV
        33 => &[Fixed(6), FullName],
        // NAPTR
        35 => &[Fixed(4), Text, Text, Text, FullName],
        // DNAME
        39 => &[FullName],
        // SVCB and HTTPS
        SVCB | HTTPS => &[Fixed(2), FullName],
        _ => &[],
    }
}

/// Reads bytes from the front.
struct Reader<'a> {
    all: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn bytes(&mut self, count: usize) -> Result<&'a [u8], Broken> {
        let bytes = (self.all.get(self.at..))
            .and_then(|rest| rest.get(..count))
            .ok_or(CUT_SHORT)?;
        self.at += count;
        Ok(bytes)
    }

    fn u16(&mut self) -> Result<u16, Broken> {
        let bytes = self.bytes(2);
        let bytes = bytes.map_err(|_| Broken("dns: overflow unpacking uint16"))?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    /// Reads a name. A part of it may be somewhere before.
    fn name(&mut self) -> Result<String, Broken> {
        let (mut name, mut length, mut jumps, mut end) = (String::new(), 1, 0, None);
        loop {
            let count = usize::from(self.bytes(1)?[0]);
            match count >> 6 {
                0 if count == 0 => break,
                0 => {
                    length += count + 1;
                    if length > LONGEST_NAME {
                        return Err(LONG_NAME);
                    }
                    self.bytes(count)?
                        .iter()
                        .for_each(|&byte| escape(byte, &mut name));
                    name.push('.');
                }
                3 => {
                    let low = usize::from(self.bytes(1)?[0]);
                    end.get_or_insert(self.at);
                    jumps += 1;
                    // More than there can be labels: it goes round.
                    if jumps > 126 {
                        return Err(Broken("dns: too many compression pointers"));
                    }
                    self.at = (count & 0x3f) << 8 | low;
                }
                _ => return Err(BAD_DATA),
            }
        }
        self.at = end.unwrap_or(self.at);
        if name.is_empty() {
            name.push('.');
        }
        Ok(name)
    }

    fn record(&mut self) -> Result<Record, Broken> {
        let name = self.name()?;
        let (kind, class) = (self.u16()?, self.u16()?);
        let ttl = u32::from(self.u16()?) << 16 | u32::from(self.u16()?);
        let length = usize::from(self.u16()?);
        let end = self.at + length;
        if end > self.all.len() {
            return Err(CUT_SHORT);
        }
        let mut data = Vec::new();
        // An update may name a kind and say nothing about it.
        if length > 0 {
            for part in parts(kind) {
                data.push(match part {
                    Part::Fixed(count) => Piece::Bytes(self.bytes(*count)?.to_vec()),
                    Part::Name | Part::FullName => Piece::Name(self.name()?),
                    Part::Text => {
                        let count = usize::from(*self.all.get(self.at).ok_or(CUT_SHORT)?);
                        Piece::Bytes(self.bytes(1 + count)?.to_vec())
                    }
                });
            }
            let rest = end.checked_sub(self.at).ok_or(BAD_DATA)?;
            let wants = match kind {
                A => Some(4),
                AAAA => Some(16),
                2..=9 | 12 | 14 | 15 => Some(0),
                _ => None,
            };
            if wants.is_some_and(|wants| wants != rest) {
                return Err(BAD_DATA);
            }
            if rest > 0 {
                data.push(Piece::Bytes(self.bytes(rest)?.to_vec()));
            }
        }
        Ok(Record {
            name,
            kind,
            class,
            ttl,
            data,
        })
    }
}

/// Writes a byte of a label so that it can be told from a dot between labels.
fn escape(byte: u8, out: &mut String) {
    match byte {
        b'.' | b' ' | b'\'' | b'@' | b';' | b'(' | b')' | b'"' | b'\\' => {
            out.extend(['\\', char::from(byte)]);
        }
        b'!'..=b'~' => out.push(char::from(byte)),
        _ => out.push_str(&format!("\\{byte:03}")),
    }
}

/// Takes a name apart into the bytes of its labels.
fn labels(name: &str) -> Result<Vec<Vec<u8>>, Broken> {
    let (mut labels, mut label, mut length) = (Vec::new(), Vec::new(), 1);
    let mut bytes = name.bytes().peekable();
    if name == "." {
        return Ok(labels);
    }
    while let Some(byte) = bytes.next() {
        match byte {
            b'\\' => {
                let rest: Vec<u8> = bytes.clone().take(3).collect();
                if rest.len() == 3 && rest.iter().all(u8::is_ascii_digit) {
                    let value = rest
                        .iter()
                        .fold(0, |sum, digit| sum * 10 + u32::from(digit - b'0'));
                    label.push(value.to_le_bytes()[0]);
                    bytes.nth(2);
                } else {
                    label.push(bytes.next().ok_or(BAD_DATA)?);
                }
                continue;
            }
            b'.' => {}
            _ => {
                label.push(byte);
                continue;
            }
        }
        if label.is_empty() || label.len() > 63 {
            return Err(BAD_DATA);
        }
        length += label.len() + 1;
        labels.push(std::mem::take(&mut label));
    }
    if !label.is_empty() {
        return Err(Broken("dns: domain must be fully qualified"));
    }
    if length > LONGEST_NAME {
        return Err(LONG_NAME);
    }
    Ok(labels)
}

/// Writes a message.
#[derive(Default)]
struct Writer {
    out: Vec<u8>,
    /// Where names that were written begin. Later ones point there.
    names: HashMap<Vec<Vec<u8>>, u16>,
}

impl Writer {
    fn u16(&mut self, value: u16) {
        self.out.extend(value.to_be_bytes());
    }

    fn name(&mut self, name: &str, may_point: bool) -> Result<(), Broken> {
        let labels = labels(name)?;
        for at in 0..labels.len() {
            if let (Some(place), true) = (self.names.get(&labels[at..]), may_point) {
                self.u16(0xc000 | *place);
                return Ok(());
            }
            if let Ok(place @ ..0x4000) = u16::try_from(self.out.len()) {
                self.names.entry(labels[at..].to_vec()).or_insert(place);
            }
            let label = &labels[at];
            self.out.push(label.len().to_le_bytes()[0]);
            self.out.extend(label);
        }
        self.out.push(0);
        Ok(())
    }

    fn record(&mut self, record: &Record) -> Result<(), Broken> {
        self.name(&record.name, true)?;
        self.u16(record.kind);
        self.u16(record.class);
        self.out.extend(record.ttl.to_be_bytes());
        let start = self.out.len();
        self.u16(0);
        let parts = parts(record.kind);
        for (at, piece) in record.data.iter().enumerate() {
            match piece {
                Piece::Bytes(bytes) => self.out.extend(bytes),
                Piece::Name(name) => self.name(name, matches!(parts.get(at), Some(Part::Name)))?,
            }
        }
        let length = u16::try_from(self.out.len() - start - 2).map_err(|_| BAD_DATA)?;
        self.out[start..start + 2].copy_from_slice(&length.to_be_bytes());
        Ok(())
    }
}

impl Message {
    /// Asks for one kind of record of a name.
    pub fn question(host: &str, kind: u16) -> Self {
        let dot = if host.ends_with('.') { "" } else { "." };
        Self {
            id: crate::tunnel::fastrand(0x1_0000).to_le_bytes()[..2]
                .try_into()
                .map_or(0, u16::from_le_bytes),
            recursion_desired: true,
            questions: vec![Question {
                name: format!("{host}{dot}"),
                kind,
                class: INTERNET,
            }],
            ..Self::default()
        }
    }

    /// Reads one. What is behind it is ignored.
    pub fn read(bytes: &[u8]) -> Result<Self, Broken> {
        let mut reader = Reader { all: bytes, at: 0 };
        let (id, bits) = (reader.u16()?, reader.u16()?);
        let counts = [reader.u16()?, reader.u16()?, reader.u16()?, reader.u16()?];
        let bit = |at: u32| bits >> at & 1 == 1;
        let [low, high] = bits.to_le_bytes();
        let mut message = Self {
            id,
            is_response: bit(15),
            opcode: high >> 3 & 15,
            is_authoritative: bit(10),
            is_cut_short: bit(9),
            recursion_desired: bit(8),
            recursion_available: bit(7),
            zero: bit(6),
            is_authentic: bit(5),
            checking_disabled: bit(4),
            code: low & 15,
            ..Self::default()
        };
        // A message may end behind any of its records, as long as none is broken: some servers count wrongly.
        for _ in 0..counts[0] {
            if reader.at == bytes.len() {
                return Ok(message);
            }
            message.questions.push(Question {
                name: reader.name()?,
                kind: reader.u16()?,
                class: reader.u16()?,
            });
        }
        for (count, records) in counts[1..].iter().zip(message.sections()) {
            for _ in 0..*count {
                if reader.at < bytes.len() {
                    records.push(reader.record()?);
                }
            }
        }
        Ok(message)
    }

    /// Writes it. Names that stand there already are pointed to.
    pub fn write(&self) -> Result<Vec<u8>, Broken> {
        self.write_within(usize::MAX)
    }

    /// Writes it in `size` bytes at most. What does not fit is left out, and the message says so.
    pub fn write_within(&self, size: usize) -> Result<Vec<u8>, Broken> {
        let mut writer = Writer::default();
        let bits = [
            (15, self.is_response),
            (10, self.is_authoritative),
            (9, self.is_cut_short),
            (8, self.recursion_desired),
            (7, self.recursion_available),
            (6, self.zero),
            (5, self.is_authentic),
            (4, self.checking_disabled),
        ];
        let bits = bits.iter().map(|(at, is_set)| u16::from(*is_set) << at);
        let bits =
            bits.sum::<u16>() | u16::from(self.opcode & 15) << 11 | u16::from(self.code & 15);
        writer.u16(self.id);
        writer.u16(bits);
        writer.out.extend([0; 8]);
        for question in &self.questions {
            writer.name(&question.name, true)?;
            writer.u16(question.kind);
            writer.u16(question.class);
        }
        let mut counts = [self.questions.len(), 0, 0, 0];
        // What the two ends tell each other about themselves always has its place.
        let own = self.extras.iter().find(|record| record.kind == OPT);
        let mut own_bytes = Writer::default();
        if let Some(own) = own {
            own_bytes.record(own)?;
        }
        let limit = size.saturating_sub(own_bytes.out.len());
        let mut is_full = writer.out.len() >= limit;
        let mut is_cut_short = false;
        for (at, records) in [&self.answers, &self.authorities, &self.extras]
            .into_iter()
            .enumerate()
        {
            for record in records {
                if own.is_some_and(|own| std::ptr::eq(own, record)) {
                    continue;
                }
                let before = writer.out.len();
                if !is_full {
                    writer.record(record)?;
                    if writer.out.len() > limit {
                        writer.out.truncate(before);
                        is_full = true;
                    }
                }
                if is_full {
                    is_cut_short = true;
                    break;
                }
                counts[at + 1] += 1;
            }
        }
        if own.is_some() {
            writer.out.extend(own_bytes.out);
            counts[3] += 1;
        }
        if is_cut_short {
            writer.out[2] |= 2;
        }
        for (at, count) in counts.into_iter().enumerate() {
            let count = u16::try_from(count).map_err(|_| BAD_DATA)?;
            writer.out[4 + 2 * at..6 + 2 * at].copy_from_slice(&count.to_be_bytes());
        }
        Ok(writer.out)
    }

    /// Makes this the answer to `question`.
    pub fn answer_to(&mut self, question: &Self, code: u8) {
        self.id = question.id;
        self.is_response = true;
        self.opcode = question.opcode;
        if self.opcode == 0 {
            self.recursion_desired = question.recursion_desired;
            self.checking_disabled = question.checking_disabled;
        }
        self.code = code;
        if let Some(first) = question.questions.first() {
            self.questions = vec![first.clone()];
        }
    }

    /// An answer that says there is nothing.
    pub fn nothing_for(question: &Self) -> Self {
        let mut answer = Self::default();
        answer.answer_to(question, SUCCESS);
        answer.is_authoritative = true;
        answer.recursion_available = true;
        answer
    }

    /// The addresses in the answer.
    pub fn addresses(&self) -> impl Iterator<Item = IpAddr> {
        self.answers.iter().filter_map(Record::ip)
    }

    /// The host that is asked for.
    pub fn host(&self) -> &str {
        self.questions.first().map_or("", Question::host)
    }

    /// All records.
    pub fn records(&self) -> impl Iterator<Item = &Record> {
        (self.answers.iter())
            .chain(&self.authorities)
            .chain(&self.extras)
    }

    pub fn sections(&mut self) -> [&mut Vec<Record>; 3] {
        [&mut self.answers, &mut self.authorities, &mut self.extras]
    }

    /// What the sender says about itself.
    pub fn extension(&self) -> Option<&Record> {
        self.extras.iter().find(|record| record.kind == OPT)
    }

    /// How much an answer over UDP may hold.
    pub fn room(&self) -> usize {
        self.extension()
            .map_or(512, |own| usize::from(own.class).max(512))
    }
}

#[cfg(test)]
mod tests {
    use super::{A, Broken, Message, OPT, Piece, Record};

    fn answer() -> Message {
        let mut message = Message::question("www.Example.com", A);
        message.id = 7;
        message.is_response = true;
        message.answers = vec![
            Record::alias("www.Example.com.", "Example.com.".to_owned(), 60),
            Record::address("Example.com.", [192, 0, 2, 1].into(), 60),
        ];
        message
    }

    #[test]
    fn what_is_written_is_read() {
        let message = answer();
        let bytes = message.write().unwrap();
        // The second name points into the first, and the third is that place.
        assert_eq!(bytes.len(), 12 + 17 + 4 + (2 + 10 + 2) + (2 + 10 + 4));
        assert_eq!(Message::read(&bytes), Ok(message));
    }

    #[test]
    fn odd_bytes_of_names_are_kept() {
        let mut bytes = vec![0; 12];
        bytes[5] = 1;
        bytes.extend(b"\x05a.\\\x07\xff\x01b\0\0\x01\0\x01");
        let message = Message::read(&bytes).unwrap();
        assert_eq!(message.questions[0].name, r"a\.\\\007\255.b.");
        assert_eq!(message.write().unwrap(), bytes);
    }

    #[test]
    fn broken_messages_are_refused() {
        let bytes = answer().write().unwrap();
        for end in 0..bytes.len() {
            // Between two records it is taken.
            let is_whole = [12, 33, 47].contains(&end);
            assert_eq!(Message::read(&bytes[..end]).is_ok(), is_whole, "{end}");
        }
        let mut round = vec![0; 12];
        round[5] = 1;
        round.extend(b"\x01a\xc0\x0c\0\x01\0\x01");
        let why = Broken("dns: too many compression pointers");
        assert_eq!(Message::read(&round), Err(why));
        assert!(Message::question(&"a".repeat(64), A).write().is_err());
        assert!(Message::question("a..b", A).write().is_err());
        assert!(Message::question(&"a.".repeat(128), A).write().is_err());
    }

    #[test]
    fn what_does_not_fit_is_left_out() {
        let mut message = answer();
        let one = message.answers[1].clone();
        message.answers = vec![one; 100];
        message.extras.push(Record {
            name: ".".to_owned(),
            kind: OPT,
            class: 1232,
            ttl: 0,
            data: vec![Piece::Bytes(vec![0, 10, 0, 1, 5])],
        });
        assert_eq!(message.room(), 1232);
        let bytes = message.write_within(512).unwrap();
        assert!(bytes.len() <= 512 && bytes.len() > 490);
        let read = Message::read(&bytes).unwrap();
        assert!(read.is_cut_short && read.extension().is_some());
        assert_eq!(read.answers.len(), 28);
        assert!(
            !Message::read(&message.write().unwrap())
                .unwrap()
                .is_cut_short
        );
    }
}
