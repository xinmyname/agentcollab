use aws_lc_rs::{digest, rand};
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use subtle::ConstantTimeEq;

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    rand::fill(&mut bytes).expect("the system random source failed");
    bytes
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A random fraction from 0 up to 1.
pub fn random_fraction() -> f64 {
    f64::from(u32::from_be_bytes(random())) / (f64::from(u32::MAX) + 1.0)
}

pub fn new_id() -> String {
    hex(&random::<8>())
}

pub fn new_join_secret() -> String {
    hex(&random::<16>())
}

pub fn new_token() -> String {
    BASE64_URL_SAFE_NO_PAD.encode(random::<32>())
}

pub fn sha256(value: &str) -> String {
    hex(digest::digest(&digest::SHA256, value.as_bytes()).as_ref())
}

/// Whether `text` is exactly `len` lowercase hexadecimal digits.
pub fn is_hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Compares a presented secret with a stored SHA-256 hex digest in constant time.
pub fn matches(secret: &str, digest: &str) -> bool {
    let digest = digest.to_ascii_lowercase();
    is_hex(&digest, 64) && bool::from(sha256(secret).as_bytes().ct_eq(digest.as_bytes()))
}
