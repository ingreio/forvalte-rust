use std::fmt;
use base64::{Engine, engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD}};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
pub use crate::PublicKeyEntry;

impl PublicKeyEntry {
    pub fn from_bytes(kid: impl Into<String>, bytes: [u8; 32]) -> Self { Self::new(kid, URL_SAFE_NO_PAD.encode(bytes)) }
}

#[derive(Deserialize)]
struct Header { alg: String, typ: String, kid: String }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicenseClaims {
    pub iss: String, pub app: String, pub jti: String, pub plan: String, pub entitlements: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub capacity: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub label: Option<String>,
    pub iat: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub exp: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LicenseError {
    MalformedToken, UnsupportedAlgorithm(String), InvalidType(String), UnknownKey(String),
    InvalidPublicKey, InvalidSignature, InvalidIssuer(String),
    AppMismatch { expected: String, actual: String }, Expired { exp: i64 },
}
impl fmt::Display for LicenseError { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{self:?}") } }
impl std::error::Error for LicenseError {}

fn decode_key(s: &str) -> Result<VerifyingKey, LicenseError> {
    let raw = URL_SAFE_NO_PAD.decode(s).or_else(|_| URL_SAFE.decode(s))
        .or_else(|_| STANDARD.decode(s)).or_else(|_| STANDARD_NO_PAD.decode(s))
        .map_err(|_| LicenseError::InvalidPublicKey)?;
    VerifyingKey::from_bytes(&raw.try_into().map_err(|_| LicenseError::InvalidPublicKey)?).map_err(|_| LicenseError::InvalidPublicKey)
}

pub fn verify_license(token: &str, expected_app: &str, keys: &[PublicKeyEntry], now_unix: i64) -> Result<LicenseClaims, LicenseError> {
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else { return Err(LicenseError::MalformedToken); };
    if h.is_empty() || p.is_empty() || s.is_empty() { return Err(LicenseError::MalformedToken); }
    let hdr: Header = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(h).map_err(|_| LicenseError::MalformedToken)?).map_err(|_| LicenseError::MalformedToken)?;
    if hdr.alg != "EdDSA" { return Err(LicenseError::UnsupportedAlgorithm(hdr.alg)); }
    if hdr.typ != "forvalte-license+jwt" { return Err(LicenseError::InvalidType(hdr.typ)); }
    let entry = keys.iter().find(|k| k.kid == hdr.kid).ok_or(LicenseError::UnknownKey(hdr.kid))?;
    let vk = decode_key(&entry.public_key)?;
    let sig: [u8; 64] = URL_SAFE_NO_PAD.decode(s).map_err(|_| LicenseError::InvalidSignature)?.try_into().map_err(|_| LicenseError::InvalidSignature)?;
    vk.verify_strict(format!("{h}.{p}").as_bytes(), &Signature::from_bytes(&sig)).map_err(|_| LicenseError::InvalidSignature)?;
    let claims: LicenseClaims = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p).map_err(|_| LicenseError::MalformedToken)?).map_err(|_| LicenseError::MalformedToken)?;
    if claims.iss != "forvalte" { return Err(LicenseError::InvalidIssuer(claims.iss)); }
    if claims.app != expected_app { return Err(LicenseError::AppMismatch { expected: expected_app.to_owned(), actual: claims.app }); }
    if let Some(exp) = claims.exp && now_unix >= exp { return Err(LicenseError::Expired { exp }); }
    Ok(claims)
}
