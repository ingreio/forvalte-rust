# forvalte (Rust SDK)

Offline license verification, the Forvalte API client and webhook verification.

| Feature | Default | Provides |
| --- | --- | --- |
| `license` | yes | `license::verify_license` (Ed25519, offline) |
| `flow` | yes | request/response types and purchase-flow helpers |
| `webhook` | yes | `webhook::verify_webhook` (HMAC-SHA256, constant time) |
| `http` | no | `http::Client`, the async API client (reqwest + rustls) |

Shared test vectors live in `testdata/license-vectors.json` and `testdata/webhook-vectors.json`.

## Install from crates.io

Add this entry under `[dependencies]` in `Cargo.toml`.

```toml
forvalte = "1.1.0"
```

## Identify customers

Register or update optional customer metadata (`PUT /v1/customers/{customerId}`,
no `Idempotency-Key` required). Omitted (`None`) fields preserve existing values
and `Some("")` clears a field.

```rust
// Async HTTP client (`features = ["http"]`), server key or publishable key + user token:
use forvalte::http::Client;
use forvalte::types::IdentifyRequest;

let client = Client::new("https://api.forvalte.com", "fvt_sec_...");
// Or: Client::new("https://api.forvalte.com", "fvt_pub_...").with_user_token(user_jwt);
let identified = client.identify(
    "customer-1",
    &IdentifyRequest::default().with_name("Ada Lovelace").with_email("ada@example.com"),
).await?;

// Offline request builder (default `flow` feature, no `reqwest`):
use forvalte::types::{identify_request, IdentifiedCustomer};

let req = identify_request("customer-1", IdentifyRequest::default().with_name("Ada Lovelace"));
let url = req.url("https://api.forvalte.com");
let body = req.json_body()?;
// Send `req.method` ("PUT") with `body` and decode 200 JSON into `IdentifiedCustomer`.
```

## Webhooks (your server)

```rust
use forvalte::webhook::{verify_webhook, DEFAULT_TOLERANCE_SECONDS};
// `body` is the raw request body, before any JSON parsing.
let ok = verify_webhook(body, signature_header, &secret, now_unix, DEFAULT_TOLERANCE_SECONDS);
```

The header is `Forvalte-Signature: t=<unix>,v1=<hex>`. Several `v1` values may be
present during secret rotation; any match passes. Return 2xx only after you
have processed or durably queued the event, then re-read the entitlement from
Forvalte rather than trusting the event body for access.

## Tauri v2 desktop apps

A desktop app needs no server of its own for licenses. It ships only the app
ID and the Forvalte base URL; it never holds a Forvalte server API key. The
license-key and refresh endpoints are public, and verification runs offline.

```toml
# src-tauri/Cargo.toml
forvalte = { version = "1.1.0", features = ["http"] }
```

```rust
// src-tauri/src/lib.rs
use forvalte::http::Client as ForvalteClient;
use forvalte::license::{verify_license, LicenseClaims, PublicKeyEntry};
use forvalte::types::RefreshLicenseRequest;
use std::sync::Mutex;

const APP: &str = "my-app";
const BASE_URL: &str = "https://api.forvalte.com";

struct Keys(Mutex<Vec<PublicKeyEntry>>); // cache; persist to disk to verify fully offline

fn now() -> i64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64 }

/// Offline check: run at startup and before gated features.
#[tauri::command]
fn check_license(token: String, keys: tauri::State<Keys>) -> Result<LicenseClaims, String> {
    verify_license(&token, APP, &keys.0.lock().unwrap(), now()).map_err(|e| e.to_string())
}

/// Online, occasionally: fetch current keys, then exchange the license key for a fresh token.
#[tauri::command]
async fn refresh_license(license_key: String, keys: tauri::State<'_, Keys>) -> Result<LicenseClaims, String> {
    let client = ForvalteClient::new(BASE_URL, ""); // public endpoints only: no API key
    let fetched = client.license_keys(APP).await.map_err(|e| e.to_string())?.keys;
    *keys.0.lock().unwrap() = fetched.clone();
    let token = client.refresh_license(APP, &RefreshLicenseRequest { license_key }).await.map_err(|e| e.to_string())?.license;
    // Store `token` (e.g. tauri-plugin-store) so check_license works offline next launch.
    verify_license(&token, APP, &fetched, now()).map_err(|e| e.to_string())
}

pub fn run() {
    tauri::Builder::default()
        .manage(Keys(Mutex::new(Vec::new())))
        .invoke_handler(tauri::generate_handler![check_license, refresh_license])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
```

```ts
// frontend
import { invoke } from "@tauri-apps/api/core";
const claims = await invoke("check_license", { token });
```

Notes:

- A one-time license has no `exp` and verifies forever; a subscription license
  expires, so refresh before `exp` and treat `Expired` as "refresh, then gate".
- A failed refresh (offline, 503) is not a revoked license: keep honouring the
  stored token until it expires.
- Ship the current public keys in the app too, so the first launch works offline.
- Purchases and subscription management still go through your web checkout or
  store flow; the desktop app only verifies what Forvalte issued.
