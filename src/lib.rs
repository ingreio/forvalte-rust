use serde::{Deserialize, Serialize};

#[cfg(feature = "license")] pub mod license;
#[cfg(feature = "flow")] pub mod types;
#[cfg(feature = "flow")] pub mod flow;
#[cfg(feature = "http")] pub mod http;
#[cfg(feature = "webhook")] pub mod webhook;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeyEntry {
    #[serde(rename = "keyId", alias = "kid")]
    pub kid: String,
    #[serde(alias = "x", alias = "key")]
    pub public_key: String,
}
impl PublicKeyEntry {
    pub fn new(kid: impl Into<String>, public_key: impl Into<String>) -> Self {
        Self { kid: kid.into(), public_key: public_key.into() }
    }
}
