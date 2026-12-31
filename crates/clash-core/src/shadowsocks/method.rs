//! The ciphers there are, and their keys.

use super::Server;
use crate::base64::{self, Letters};
use crate::config::proxy_options::Shadowsocks;
use crate::error::{Error, error};

/// How a cipher is used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Nothing is encrypted.
    Plain,
    /// Sealed chunks, with a key made from the password.
    Sealed,
    /// The edition of 2022, with keys that are written out.
    Sealed2022 {
        /// Whether several users may share a server, each with a key of its own.
        has_users: bool,
    },
    /// Encrypted without any check, as in the beginning.
    Unchecked,
}

/// A cipher.
#[derive(Debug, PartialEq, Eq)]
pub struct Method {
    pub name: &'static str,
    pub kind: Kind,
    /// How many bytes its key has.
    pub key: usize,
    /// How many bytes of chance stand in front.
    pub salt: usize,
}

const fn sealed(name: &'static str, key: usize) -> Method {
    let kind = Kind::Sealed;
    Method {
        name,
        kind,
        key,
        salt: key,
    }
}

const fn sealed_2022(name: &'static str, key: usize, has_users: bool) -> Method {
    let kind = Kind::Sealed2022 { has_users };
    Method {
        name,
        kind,
        key,
        salt: key,
    }
}

const fn unchecked(name: &'static str, key: usize, salt: usize) -> Method {
    let kind = Kind::Unchecked;
    Method {
        name,
        kind,
        key,
        salt,
    }
}

/// All that mihomo v1.19.36 knows.
pub const METHODS: [Method; 39] = [
    Method {
        name: "none",
        kind: Kind::Plain,
        key: 0,
        salt: 0,
    },
    sealed("aes-128-gcm", 16),
    sealed("aes-192-gcm", 24),
    sealed("aes-256-gcm", 32),
    sealed("chacha20-ietf-poly1305", 32),
    sealed("xchacha20-ietf-poly1305", 32),
    sealed("chacha8-ietf-poly1305", 32),
    sealed("xchacha8-ietf-poly1305", 32),
    sealed("rabbit128-poly1305", 16),
    sealed("aes-128-ccm", 16),
    sealed("aes-192-ccm", 24),
    sealed("aes-256-ccm", 32),
    sealed("aes-128-gcm-siv", 16),
    sealed("aes-256-gcm-siv", 32),
    sealed("aegis-128l", 16),
    sealed("aegis-256", 32),
    sealed("aez-384", 48),
    sealed("deoxys-ii-256-128", 32),
    sealed("lea-128-gcm", 16),
    sealed("lea-192-gcm", 24),
    sealed("lea-256-gcm", 32),
    sealed("ascon128", 16),
    sealed("ascon128a", 16),
    sealed_2022("2022-blake3-aes-128-gcm", 16, true),
    sealed_2022("2022-blake3-aes-256-gcm", 32, true),
    sealed_2022("2022-blake3-chacha20-poly1305", 32, false),
    sealed_2022("2022-blake3-chacha8-poly1305", 32, false),
    sealed_2022("2022-blake3-aes-128-ccm", 16, true),
    sealed_2022("2022-blake3-aes-256-ccm", 32, true),
    unchecked("aes-128-ctr", 16, 16),
    unchecked("aes-192-ctr", 24, 16),
    unchecked("aes-256-ctr", 32, 16),
    unchecked("aes-128-cfb", 16, 16),
    unchecked("aes-192-cfb", 24, 16),
    unchecked("aes-256-cfb", 32, 16),
    unchecked("rc4-md5", 16, 16),
    unchecked("chacha20-ietf", 32, 12),
    unchecked("xchacha20", 32, 24),
    unchecked("chacha20", 32, 8),
];

/// What the password of a profile stands for.
#[derive(Clone, PartialEq, Eq)]
pub enum Secret {
    None,
    /// Keys are made from it.
    Password(Vec<u8>),
    /// The keys themselves. The last is the user's, and those before it lead there.
    Keys(Vec<Vec<u8>>),
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // It must not get into a log.
        f.write_str("Secret")
    }
}

/// What a profile asks for.
#[derive(Clone, Copy)]
pub struct Asked<'a> {
    pub server: &'a str,
    pub port: isize,
    pub cipher: &'a str,
    pub password: &'a str,
    pub plugin: &'a str,
    pub udp_over_tcp: bool,
    pub udp_over_tcp_version: isize,
}

impl<'a> From<&'a Shadowsocks> for Asked<'a> {
    fn from(options: &'a Shadowsocks) -> Self {
        Self {
            server: &options.server,
            port: options.port,
            cipher: &options.cipher,
            password: &options.password,
            plugin: &options.plugin,
            udp_over_tcp: options.udp_over_tcp,
            udp_over_tcp_version: options.udp_over_tcp_version,
        }
    }
}

impl Asked<'_> {
    /// The server and its port, as errors show them.
    pub fn at(&self) -> String {
        let Self { server, port, .. } = self;
        if server.contains([':', '%']) {
            format!("[{server}]:{port}")
        } else {
            format!("{server}:{port}")
        }
    }

    /// Refuses what mihomo refuses in a profile. What only this core cannot do yet does not spoil the whole of it.
    pub fn check(&self) -> Result<(&'static Method, Secret), Error> {
        let at = self.at();
        let found = find(self.cipher, self.password);
        let found = found.or_else(|why| {
            let cipher = self.cipher;
            error(format!("ss {at} cipher: {cipher} initialize error: {why}"))
        })?;
        if !(0..=2).contains(&self.udp_over_tcp_version) {
            let version = self.udp_over_tcp_version;
            return error(format!(
                "ss {at} unknown udp over tcp protocol version: {version}"
            ));
        }
        Ok(found)
    }

    /// Finds the cipher and its keys, or says what cannot be done.
    pub fn read(&self) -> Result<Server, Error> {
        let (method, secret) = self.check()?;
        let at = self.at();
        if !self.plugin.is_empty() {
            let plugin = self.plugin;
            return error(format!("ss {at} plugin {plugin} is not supported yet"));
        }
        if self.udp_over_tcp {
            return error(format!("ss {at} udp-over-tcp is not supported yet"));
        }
        let cipher = self.cipher;
        Server::with(method, secret)
            .ok_or_else(|| Error(format!("ss {at} cipher {cipher} is not supported yet")))
    }
}

fn find(cipher: &str, password: &str) -> Result<(&'static Method, Secret), String> {
    let Some(method) = METHODS.iter().find(|method| method.name == cipher) else {
        return Err(format!("unknown method: {cipher}"));
    };
    let missing = || Err("missing password".to_owned());
    let secret = match method.kind {
        Kind::Plain => Secret::None,
        Kind::Sealed | Kind::Unchecked if password.is_empty() => return missing(),
        Kind::Sealed | Kind::Unchecked => Secret::Password(password.into()),
        Kind::Sealed2022 { .. } if password.is_empty() => return missing(),
        Kind::Sealed2022 { has_users } => {
            let keys = password.split(':').map(|key| {
                base64::decode(key.as_bytes(), Letters::Standard, true).map_err(|broken| {
                    let at = broken.at;
                    format!("decode key: illegal base64 data at input byte {at}")
                })
            });
            let keys = keys.collect::<Result<Vec<_>, _>>()?;
            if keys.len() > 1 && !has_users {
                let why = "Shadowsocks 2022 EIH support only available in AES ciphers";
                return Err(why.to_owned());
            }
            if let Some(key) = keys.iter().find(|key| key.len() != method.key) {
                let (wanted, got) = (method.key, key.len());
                return Err(format!("bad key length, required {wanted}, got {got}"));
            }
            Secret::Keys(keys)
        }
    };
    Ok((method, secret))
}

#[cfg(test)]
mod tests {
    use super::{Asked, Kind, METHODS, Method, Secret};

    const ASKED: Asked<'_> = Asked {
        server: "example.com",
        port: 8388,
        cipher: "aes-128-gcm",
        password: "made up",
        plugin: "",
        udp_over_tcp: false,
        udp_over_tcp_version: 0,
    };

    fn why(asked: Asked<'_>) -> String {
        asked.read().err().unwrap().to_string()
    }

    /// `count` zeros in base64.
    fn key(count: usize) -> String {
        crate::base64::encode(&vec![0; count])
    }

    #[test]
    fn every_cipher_is_found_by_its_name_alone() {
        for method in &METHODS {
            let password = match method.kind {
                Kind::Sealed2022 { .. } => key(method.key),
                _ => "made up".to_owned(),
            };
            let (cipher, password) = (method.name, &*password);
            let found = Asked {
                cipher,
                password,
                ..ASKED
            }
            .check()
            .unwrap();
            assert_eq!(found.0, method);
        }
        let mut names: Vec<_> = METHODS.iter().map(|method| method.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), METHODS.len());
    }

    #[test]
    fn errors_are_worded_as_in_mihomo() {
        let front = "Clash Core: ss example.com:8388 cipher:";
        for (cipher, password, expected) in [
            ("AES-128-GCM", "a", "unknown method: AES-128-GCM"),
            ("", "a", "unknown method: "),
            ("aes-128-gcm", "", "missing password"),
            ("rc4-md5", "", "missing password"),
            ("2022-blake3-aes-128-gcm", "", "missing password"),
            (
                "2022-blake3-aes-128-gcm",
                "!",
                "decode key: illegal base64 data at input byte 0",
            ),
            (
                "2022-blake3-aes-128-gcm",
                &key(32),
                "bad key length, required 16, got 32",
            ),
            (
                "2022-blake3-aes-256-gcm",
                ":",
                "bad key length, required 32, got 0",
            ),
            (
                "2022-blake3-chacha20-poly1305",
                &[key(32), key(32)].join(":"),
                "Shadowsocks 2022 EIH support only available in AES ciphers",
            ),
        ] {
            let why = why(Asked {
                cipher,
                password,
                ..ASKED
            });
            assert_eq!(
                why,
                format!("{front} {cipher} initialize error: {expected}")
            );
        }
    }

    #[test]
    fn keys_of_users_keep_their_order() {
        let password = "AAAAAAAAAAAAAAAAAAAAAA==:AQEBAQEBAQEBAQEBAQEBAQ==";
        let cipher = "2022-blake3-aes-128-gcm";
        let (_, secret) = Asked {
            cipher,
            password,
            ..ASKED
        }
        .check()
        .unwrap();
        assert!(secret == Secret::Keys(vec![vec![0; 16], vec![1; 16]]));
        assert_eq!(format!("{secret:?}"), "Secret");
    }

    #[test]
    fn none_needs_no_password() {
        let (cipher, password) = ("none", "");
        assert!(
            Asked {
                cipher,
                password,
                ..ASKED
            }
            .read()
            .is_ok()
        );
    }

    #[test]
    fn ciphers_without_a_crate_are_refused_by_name_alone() {
        let is_missing = |method: &&Method| {
            let password = match method.kind {
                Kind::Sealed2022 { .. } => key(method.key),
                _ => "made up".to_owned(),
            };
            let asked = Asked {
                cipher: method.name,
                password: &password,
                ..ASKED
            };
            let read = asked.read();
            if let Err(why) = &read {
                let expected = format!(
                    "Clash Core: ss example.com:8388 cipher {} is not supported yet",
                    method.name
                );
                assert_eq!(why.to_string(), expected);
            }
            read.is_err()
        };
        let missing: Vec<_> = METHODS.iter().filter(is_missing).map(|m| m.name).collect();
        let expected = [
            "rabbit128-poly1305",
            "aez-384",
            "lea-128-gcm",
            "lea-192-gcm",
            "lea-256-gcm",
            "ascon128",
            "ascon128a",
        ];
        assert_eq!(missing, expected);
    }

    #[test]
    fn what_cannot_be_done_is_refused_and_not_ignored() {
        let plugin = "obfs";
        assert_eq!(
            why(Asked { plugin, ..ASKED }),
            "Clash Core: ss example.com:8388 plugin obfs is not supported yet"
        );
        let udp_over_tcp = true;
        assert_eq!(
            why(Asked {
                udp_over_tcp,
                ..ASKED
            }),
            "Clash Core: ss example.com:8388 udp-over-tcp is not supported yet"
        );
        let udp_over_tcp_version = 3;
        assert_eq!(
            why(Asked {
                udp_over_tcp_version,
                server: "2001:db8::1",
                ..ASKED
            }),
            "Clash Core: ss [2001:db8::1]:8388 unknown udp over tcp protocol version: 3"
        );
    }
}
