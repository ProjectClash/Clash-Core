//! What the tests that ask the answers of the reference core share.

#[allow(dead_code, reason = "only one test asks the API")]
pub mod api;
#[allow(dead_code, reason = "only one test asks for names")]
pub mod names;
#[allow(dead_code, reason = "only one test goes through proxies")]
pub mod shadow;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use clash_core::geo::{Data, Geo};
use serde::de::DeserializeOwned;

#[allow(dead_code, reason = "not every test reads cases")]
pub fn read<T: DeserializeOwned>(path: &Path) -> T {
    let text = fs::read_to_string(path).unwrap_or_else(|why| panic!("{}: {why}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|why| panic!("{}: {why}", path.display()))
}

/// What an error says behind the name of this core.
#[allow(dead_code, reason = "not every test asks for an error")]
pub fn said(why: &clash_core::Error) -> String {
    let text = why.to_string();
    text.strip_prefix("Clash Core: ")
        .expect("our name")
        .to_owned()
}

pub fn bytes(base64: &str) -> Vec<u8> {
    let digits = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let (mut bytes, mut value, mut bits) = (Vec::new(), 0_u32, 0);
    for byte in base64.trim_end_matches('=').bytes() {
        let digit = digits.iter().position(|&digit| digit == byte);
        value = value << 6 | u32::try_from(digit.expect("base64")).expect("a digit");
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((value >> bits & 0xff) as u8);
        }
    }
    bytes
}

#[allow(dead_code, reason = "not every test needs it")]
pub fn geo(files: &BTreeMap<String, String>) -> Geo {
    let mut geo = Geo::default();
    for (name, base64) in files {
        let file: Data = Arc::new(bytes(base64));
        geo = match name.as_str() {
            "GeoSite.dat" => geo.with_sites(file),
            "GeoIP.dat" => geo.with_address_lists(file),
            "geoip.metadb" => geo.with_countries(file).expect(name),
            "ASN.mmdb" => geo.with_asn(file).expect(name),
            _ => panic!("{name}"),
        };
    }
    geo
}
