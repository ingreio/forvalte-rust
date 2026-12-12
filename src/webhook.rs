//! Verification of Forvalte outbound webhooks:
//! `Forvalte-Signature: t=<unix>,v1=<hex hmac-sha256(secret, t + "." + body)>`.
use hmac::{Hmac, Mac};
use sha2::Sha256;

pub const DEFAULT_TOLERANCE_SECONDS: i64 = 300;

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() != 64 { return None; }
    (0..64).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

/// True only when one `v1` signature matches the raw `body` and `t` is within
/// `tolerance_seconds` of `now_unix`. Signatures are compared in constant time.
pub fn verify_webhook(body: &[u8], header: &str, secret: &str, now_unix: i64, tolerance_seconds: i64) -> bool {
    let mut stamp = None;
    let mut sigs = Vec::new();
    for part in header.split(',') {
        match part.trim().split_once('=') {
            Some(("t", v)) => stamp = Some(v),
            Some(("v1", v)) => sigs.extend(decode_hex(v)),
            _ => {}
        }
    }
    let Some(t) = stamp.filter(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit())) else { return false };
    let Ok(ts) = t.parse::<i64>() else { return false };
    if (now_unix - ts).abs() > tolerance_seconds { return false; }
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret.as_bytes()) else { return false };
    mac.update(t.as_bytes());
    mac.update(b".");
    mac.update(body);
    sigs.iter().any(|sig| mac.clone().verify_slice(sig).is_ok())
}
