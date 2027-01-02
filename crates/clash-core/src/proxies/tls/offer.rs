//! A server that refuses a greeting does not say what it missed in it. This offers all that the reference offers, and sees
//! whether the server takes that: then it is this core that lacks something, and not the server that is no good.

use std::io;

use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::stream::BoxStream;
use crate::tls::random;

/// What a part of the protocol is about: a greeting.
const GREETING: u8 = 22;

/// The ciphers of Go: those of TLS 1.3, and those of 1.2 with GCM, ChaCha20 and at last CBC.
const CIPHERS: [u16; 13] = [
    0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc009, 0xc013, 0xc00a,
    0xc014,
];
/// X25519, P-256, P-384 and P-521.
const GROUPS: [u16; 4] = [0x001d, 0x0017, 0x0018, 0x0019];
/// PSS, ECDSA, Ed25519 and PKCS #1, with SHA-2.
const SIGNATURES: [u16; 10] = [
    0x0804, 0x0403, 0x0807, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0503, 0x0603,
];

/// Writes something behind its length, which takes so many bytes.
fn put(out: &mut Vec<u8>, width: usize, write: impl FnOnce(&mut Vec<u8>)) {
    let start = out.len();
    out.extend(vec![0; width]);
    write(out);
    let length = (out.len() - start - width).to_be_bytes();
    out[start..start + width].copy_from_slice(&length[length.len() - width..]);
}

fn numbers(out: &mut Vec<u8>, all: &[u16]) {
    all.iter().for_each(|one| out.extend(one.to_be_bytes()));
}

/// A greeting with all that Go offers. Nobody can go on from there, as nobody has the key to what is in it.
fn greeting(name: &ServerName<'_>, protocols: &[&str]) -> Vec<u8> {
    let mut secret = [0; 96];
    random(&mut secret);
    let mut extensions = Vec::new();
    let mut add = |kind: u16, write: &dyn Fn(&mut Vec<u8>)| {
        extensions.extend(kind.to_be_bytes());
        put(&mut extensions, 2, |out| write(out));
    };
    if let ServerName::DnsName(name) = name {
        add(0, &|out| {
            put(out, 2, |out| {
                out.push(0);
                put(out, 2, |out| out.extend(name.as_ref().as_bytes()));
            });
        });
    }
    add(10, &|out| put(out, 2, |out| numbers(out, &GROUPS)));
    add(11, &|out| out.extend([1, 0]));
    add(13, &|out| put(out, 2, |out| numbers(out, &SIGNATURES)));
    if !protocols.is_empty() {
        add(16, &|out| {
            put(out, 2, |out| {
                for one in protocols {
                    put(out, 1, |out| out.extend(one.as_bytes()));
                }
            });
        });
    }
    add(23, &|_| ());
    add(43, &|out| {
        put(out, 1, |out| numbers(out, &[0x0304, 0x0303]))
    });
    add(51, &|out| {
        put(out, 2, |out| {
            numbers(out, &GROUPS[..1]);
            put(out, 2, |out| out.extend(&secret[64..]));
        });
    });
    add(0xff01, &|out| out.push(0));

    let mut out = vec![GREETING, 3, 1];
    put(&mut out, 2, |out| {
        out.push(1);
        put(out, 3, |out| {
            out.extend([3, 3]);
            out.extend(&secret[..32]);
            put(out, 1, |out| out.extend(&secret[32..64]));
            put(out, 2, |out| numbers(out, &CIPHERS));
            out.extend([1, 0]);
            put(out, 2, |out| out.extend(&extensions));
        });
    });
    out
}

/// Whether a server answers such a greeting with its own.
pub async fn is_taken(
    mut stream: BoxStream,
    name: &ServerName<'_>,
    protocols: &[&str],
) -> io::Result<bool> {
    stream.write_all(&greeting(name, protocols)).await?;
    stream.flush().await?;
    Ok(stream.read_u8().await? == GREETING)
}
