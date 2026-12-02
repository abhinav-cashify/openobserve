// Copyright 2026 OpenObserve Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

//! Audit trail for the OSS build (Cashify fork).
//!
//! Records who did what through the API into the `audit` log stream of the `_meta` org, the
//! same place the enterprise audit trail writes to, so it is searchable from the Logs page by
//! members of `_meta` (the root user). Events are buffered in memory and written in batches.
//!
//! Recorded: every change request (POST/PUT/PATCH/DELETE) with its outcome, searches, sign-ins
//! (password and Google, successful and refused) and requests a role was not allowed to make.
//! Not recorded: data ingestion, and plain reads unless `ZO_AUDIT_INCLUDE_READS=true`.

use std::sync::Once;

use config::{
    META_ORG_ID, get_config,
    meta::{
        self_reporting::usage::AUDIT_STREAM,
        stream::{StreamParams, StreamType},
    },
    utils::json::{self, Value},
};
use parking_lot::Mutex;

const FLUSH_INTERVAL_SECS: u64 = 5;
/// Events kept while the ingester is unreachable; beyond this the oldest are dropped.
const MAX_BUFFERED: usize = 20_000;
const REDACTED: &str = "***";

static BUFFER: Mutex<Vec<Value>> = Mutex::new(Vec::new());
static FLUSHER: Once = Once::new();

/// What kind of thing happened; stored in the `event` field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// An API request that reached its handler.
    Api,
    /// A request refused because the caller's role does not allow it.
    Denied,
    LoginSuccess,
    LoginFailed,
    Logout,
}

impl Event {
    fn as_str(&self) -> &'static str {
        match self {
            Event::Api => "api",
            Event::Denied => "denied",
            Event::LoginSuccess => "login_success",
            Event::LoginFailed => "login_failed",
            Event::Logout => "logout",
        }
    }
}

#[derive(Debug, Default)]
pub struct Record {
    pub user_email: String,
    pub org_id: String,
    pub http_method: String,
    pub http_path: String,
    pub http_query_params: String,
    pub http_body: String,
    pub http_response_code: u16,
    pub client_ip: String,
    /// Free-text detail, e.g. why a sign-in was refused.
    pub detail: String,
}

pub fn enabled() -> bool {
    get_config().auth.audit_enabled
}

/// Queue one audit event. Cheap and non-blocking; a no-op when the audit trail is off.
pub fn record(event: Event, rec: Record) {
    if !enabled() {
        return;
    }
    let value = json::json!({
        "_timestamp": config::utils::time::now_micros(),
        "event": event.as_str(),
        "user_email": rec.user_email,
        "org_id": rec.org_id,
        "protocol": "Http",
        "http_method": rec.http_method,
        "http_path": rec.http_path,
        "http_query_params": redact_query(&rec.http_query_params),
        "http_body": rec.http_body,
        "http_response_code": rec.http_response_code,
        "client_ip": rec.client_ip,
        "detail": rec.detail,
    });
    {
        let mut buf = BUFFER.lock();
        if buf.len() >= MAX_BUFFERED {
            let drop_n = buf.len() - MAX_BUFFERED + 1;
            buf.drain(..drop_n);
            log::warn!("[oss-audit] buffer full, dropped {drop_n} oldest event(s)");
        }
        buf.push(value);
    }
    FLUSHER.call_once(|| {
        tokio::spawn(async {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(FLUSH_INTERVAL_SECS));
            loop {
                tick.tick().await;
                flush().await;
            }
        });
    });
}

/// Write everything buffered to the `_meta/audit` stream. On failure the events go back into
/// the buffer for the next attempt.
pub async fn flush() {
    let batch = std::mem::take(&mut *BUFFER.lock());
    if batch.is_empty() {
        return;
    }
    let stream = StreamParams::new(META_ORG_ID, AUDIT_STREAM, StreamType::Logs);
    if let Err(e) = crate::self_reporting::ingest_internal_logs(batch.clone(), stream).await {
        log::error!(
            "[oss-audit] could not write {} audit event(s), will retry: {e}",
            batch.len()
        );
        let mut buf = BUFFER.lock();
        let mut restored = batch;
        restored.append(&mut buf);
        *buf = restored;
    }
}

fn is_secret_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    ["password", "passwd", "secret", "token", "passcode", "api_key", "apikey", "authorization"]
        .iter()
        .any(|needle| k.contains(needle))
}

fn redact_value(v: &mut Value) {
    match v {
        Value::Object(map) => {
            for (k, val) in map.iter_mut() {
                if is_secret_key(k) {
                    *val = Value::String(REDACTED.to_string());
                } else {
                    redact_value(val);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(redact_value),
        _ => {}
    }
}

/// A request body made safe to store: secrets masked in JSON, anything else kept as text, and
/// the result cut to `max_bytes`.
pub fn redact_body(body: &[u8], max_bytes: usize) -> String {
    if body.is_empty() {
        return String::new();
    }
    let text = match json::from_slice::<Value>(body) {
        Ok(mut v) => {
            redact_value(&mut v);
            v.to_string()
        }
        // Not JSON: a form or free text could carry a secret we cannot find, so keep it only
        // when it does not mention one.
        Err(_) => {
            let s = String::from_utf8_lossy(body);
            if is_secret_key(&s) {
                return "<not recorded: may contain a secret>".to_string();
            }
            s.into_owned()
        }
    };
    truncate(text, max_bytes)
}

fn truncate(mut s: String, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s;
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.truncate(cut);
    s.push_str("...<truncated>");
    s
}

/// Mask secret-looking query parameters (`?token=...`).
pub fn redact_query(query: &str) -> String {
    if query.is_empty() {
        return String::new();
    }
    query
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some((k, _)) if is_secret_key(k) => format!("{k}={REDACTED}"),
            _ => pair.to_string(),
        })
        .collect::<Vec<_>>()
        .join("&")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_secrets_in_json_bodies() {
        let body = br#"{"email":"a@cashify.in","password":"hunter2","nested":{"new_password":"x","ok":1},"list":[{"api_key":"k"}]}"#;
        let out = redact_body(body, 4096);
        assert!(!out.contains("hunter2"));
        assert!(out.contains(r#""password":"***""#));
        assert!(out.contains(r#""new_password":"***""#));
        assert!(out.contains(r#""api_key":"***""#));
        assert!(out.contains("a@cashify.in"));
        assert!(out.contains(r#""ok":1"#));
    }

    #[test]
    fn keeps_plain_bodies_without_secrets_and_drops_ones_with() {
        assert_eq!(redact_body(b"select * from logs", 4096), "select * from logs");
        assert_eq!(
            redact_body(b"user=a&password=hunter2", 4096),
            "<not recorded: may contain a secret>"
        );
        assert_eq!(redact_body(b"", 4096), "");
    }

    #[test]
    fn truncates_on_a_char_boundary() {
        let out = redact_body("ééééé".as_bytes(), 5);
        assert!(out.starts_with("éé"));
        assert!(out.ends_with("...<truncated>"));
    }

    #[test]
    fn masks_secret_query_params() {
        assert_eq!(redact_query("a=1&token=abc&x=y"), "a=1&token=***&x=y");
        assert_eq!(redact_query("type=logs"), "type=logs");
        assert_eq!(redact_query(""), "");
    }
}
