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

//! Google sign-in for the OSS build (Cashify fork).
//!
//! Flow: `/auth/google/login` sends the browser to Google with a one-time `state` kept in a
//! short-lived cookie. `/auth/google/callback` checks that state, swaps the code for tokens
//! with our client secret, reads the verified email from Google, and lets the person in only
//! when an admin has already added that email to the org. The session lives server-side in the
//! sessions table; the browser holds only `Sso <session id>` in the usual `auth_tokens` cookie.
//! `/auth/google/me` tells the login page who the session belongs to.

use std::collections::HashMap;

use axum::{
    extract::Query,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use axum_extra::extract::cookie::{Cookie, SameSite};
use config::{get_config, utils::rand::generate_random_string};
use openobserve_api_common::auth::sso_session::{
    SSO_SESSION_VALUE_PREFIX, SSO_TOKEN_PREFIX, session_email,
};
use openobserve_core::users;

use crate::common::meta::user::AuthTokens;

const GOOGLE_AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const GOOGLE_USERINFO_URL: &str = "https://openidconnect.googleapis.com/v1/userinfo";
const STATE_COOKIE: &str = "o2_google_sso_state";
const STATE_TTL_SECS: i64 = 600;
/// `sessions.session_id` is `varchar(36)`; Postgres refuses a longer id and the sign-in fails.
const SESSION_ID_LEN: usize = 36;

fn web_url(path_and_query: &str) -> String {
    let cfg = get_config();
    format!("{}/web/{}", cfg.common.base_uri, path_and_query)
}

fn redirect(location: &str, cookies: &[Cookie<'static>]) -> Response {
    let mut resp = (StatusCode::FOUND, [(header::LOCATION, location.to_string())]).into_response();
    for c in cookies {
        if let Ok(v) = header::HeaderValue::from_str(&c.to_string()) {
            resp.headers_mut().append(header::SET_COOKIE, v);
        }
    }
    resp
}

fn login_error(reason: &str) -> Response {
    // Clear any half-finished state; the login page shows the reason.
    redirect(
        &web_url(&format!("login?sso_error={reason}")),
        &[expired_cookie(STATE_COOKIE)],
    )
}

fn base_cookie(name: &'static str, value: String) -> Cookie<'static> {
    let cfg = get_config();
    let mut c = Cookie::new(name, value);
    c.set_http_only(true);
    c.set_secure(cfg.auth.cookie_secure_only);
    c.set_path("/");
    // Lax, not None: the callback is a top-level navigation from Google, and Lax still sends it.
    c.set_same_site(SameSite::Lax);
    c
}

fn expired_cookie(name: &'static str) -> Cookie<'static> {
    let mut c = base_cookie(name, String::new());
    c.set_expires(time::OffsetDateTime::UNIX_EPOCH);
    c
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_string())
}

/// Whether `email` belongs to one of the allowed domains (empty list = any domain).
pub fn domain_allowed(email: &str, allowed: &str) -> bool {
    let domains: Vec<String> = allowed
        .split(',')
        .map(|d| d.trim().trim_start_matches('@').to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .collect();
    if domains.is_empty() {
        return true;
    }
    match email.rsplit_once('@') {
        Some((local, domain)) if !local.is_empty() => {
            domains.contains(&domain.to_ascii_lowercase())
        }
        _ => false,
    }
}

/// `GET /auth/google/login`: start a Google sign-in.
pub async fn login() -> Response {
    let cfg = get_config();
    if !cfg.auth.google_sso_enabled() {
        return (StatusCode::NOT_FOUND, "Google sign-in is not configured").into_response();
    }
    let state = generate_random_string(32);
    let mut url = url::Url::parse(GOOGLE_AUTH_URL).expect("static url");
    url.query_pairs_mut()
        .append_pair("client_id", &cfg.auth.google_sso_client_id)
        .append_pair("redirect_uri", &cfg.auth.google_sso_redirect_url)
        .append_pair("response_type", "code")
        .append_pair("scope", "openid email profile")
        .append_pair("state", &state)
        .append_pair("prompt", "select_account");
    // A single allowed domain lets Google preselect the right account.
    let domains: Vec<&str> = cfg
        .auth
        .google_sso_allowed_domains
        .split(',')
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .collect();
    if let [only] = domains.as_slice() {
        url.query_pairs_mut().append_pair("hd", only);
    }

    let mut state_cookie = base_cookie(STATE_COOKIE, state);
    state_cookie.set_max_age(time::Duration::seconds(STATE_TTL_SECS));
    redirect(url.as_str(), &[state_cookie])
}

#[derive(serde::Deserialize)]
struct TokenResponse {
    access_token: String,
}

#[derive(serde::Deserialize)]
struct UserInfo {
    email: Option<String>,
    email_verified: Option<bool>,
}

async fn google_email(code: &str) -> Result<String, &'static str> {
    let cfg = get_config();
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|_| "internal")?;
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("code", code)
        .append_pair("client_id", &cfg.auth.google_sso_client_id)
        .append_pair("client_secret", &cfg.auth.google_sso_client_secret)
        .append_pair("redirect_uri", &cfg.auth.google_sso_redirect_url)
        .append_pair("grant_type", "authorization_code")
        .finish();
    let resp = client
        .post(GOOGLE_TOKEN_URL)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .map_err(|e| {
            log::error!("[google-sso] token request failed: {e}");
            "google_unreachable"
        })?;
    if !resp.status().is_success() {
        log::warn!("[google-sso] token exchange refused: {}", resp.status());
        return Err("google_refused");
    }
    let token: TokenResponse = resp.json().await.map_err(|_| "google_refused")?;

    // The access token came straight from Google over TLS with our client secret, so the
    // userinfo it returns is Google's own statement about this account.
    let info: UserInfo = client
        .get(GOOGLE_USERINFO_URL)
        .bearer_auth(&token.access_token)
        .send()
        .await
        .map_err(|_| "google_unreachable")?
        .error_for_status()
        .map_err(|_| "google_refused")?
        .json()
        .await
        .map_err(|_| "google_refused")?;
    match (info.email, info.email_verified) {
        (Some(email), Some(true)) => Ok(email.trim().to_lowercase()),
        _ => Err("email_not_verified"),
    }
}

fn audit_google(email: &str, ok: bool, detail: &str) {
    use openobserve_core::oss_audit::{Event, Record, record};
    record(
        if ok { Event::LoginSuccess } else { Event::LoginFailed },
        Record {
            user_email: email.to_string(),
            org_id: get_config().auth.google_sso_org.clone(),
            http_method: "GET".to_string(),
            http_path: "auth/google/callback".to_string(),
            http_response_code: if ok { 302 } else { 403 },
            detail: detail.to_string(),
            ..Default::default()
        },
    );
}

/// `GET /auth/google/callback`: finish a Google sign-in.
pub async fn callback(headers: HeaderMap, Query(query): Query<HashMap<String, String>>) -> Response {
    let cfg = get_config();
    if !cfg.auth.google_sso_enabled() {
        return (StatusCode::NOT_FOUND, "Google sign-in is not configured").into_response();
    }
    if query.contains_key("error") {
        return login_error("cancelled");
    }
    let (Some(code), Some(state)) = (query.get("code"), query.get("state")) else {
        return login_error("invalid_request");
    };
    match cookie_value(&headers, STATE_COOKIE) {
        Some(expected) if !expected.is_empty() && expected == *state => {}
        _ => return login_error("invalid_state"),
    }

    let email = match google_email(code).await {
        Ok(email) => email,
        Err(reason) => return login_error(reason),
    };
    if !domain_allowed(&email, &cfg.auth.google_sso_allowed_domains) {
        log::warn!("[google-sso] refused {email}: domain not allowed");
        audit_google(&email, false, "google: email domain not allowed");
        return login_error("domain_not_allowed");
    }
    // Only people an admin has already added may sign in; this never creates a user.
    let org = &cfg.auth.google_sso_org;
    if users::get_user(Some(org), &email).await.is_none() {
        log::warn!("[google-sso] refused {email}: not a member of org {org}");
        audit_google(&email, false, "google: account not added by an admin");
        return login_error("not_added");
    }

    let session_id = generate_random_string(SESSION_ID_LEN);
    let hours = cfg.auth.google_sso_session_hours.max(1);
    let expires_at = chrono::Utc::now().timestamp_micros() + hours * 3_600_000_000;
    if let Err(e) = db::session::set_with_expiry(
        &session_id,
        &format!("{SSO_SESSION_VALUE_PREFIX}{email}"),
        expires_at,
    )
    .await
    {
        log::error!("[google-sso] could not store session for {email}: {e}");
        return login_error("internal");
    }

    let tokens = config::utils::json::to_string(&AuthTokens {
        access_token: format!("{SSO_TOKEN_PREFIX}{session_id}"),
        refresh_token: String::new(),
    })
    .unwrap_or_default();
    let mut auth_cookie = base_cookie("auth_tokens", config::utils::base64::encode(&tokens));
    auth_cookie.set_max_age(time::Duration::hours(hours));
    if !cfg.auth.cookie_same_site_lax {
        auth_cookie.set_same_site(SameSite::None);
    }
    log::info!("[google-sso] signed in {email}");
    audit_google(&email, true, "google");
    redirect(
        &web_url("login?sso=google"),
        &[auth_cookie, expired_cookie(STATE_COOKIE)],
    )
}

/// The session id held by a Google `auth_tokens` cookie, if that is what the cookie holds.
pub fn session_id_from_headers(headers: &HeaderMap) -> Option<String> {
    let raw = cookie_value(headers, "auth_tokens")?;
    let decoded = config::utils::base64::decode_raw(&raw).ok()?;
    let tokens: AuthTokens = config::utils::json::from_slice(&decoded).ok()?;
    tokens
        .access_token
        .strip_prefix(SSO_TOKEN_PREFIX)
        .map(|s| s.trim().to_string())
}

#[derive(serde::Serialize)]
struct Me {
    email: String,
    first_name: String,
    last_name: String,
    role: String,
}

/// `GET /auth/google/me`: who the current Google session belongs to, for the login page.
pub async fn me(headers: HeaderMap) -> Response {
    let cfg = get_config();
    let Some(session_id) = session_id_from_headers(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Some(email) = session_email(&session_id).await else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    match users::get_user(Some(&cfg.auth.google_sso_org), &email).await {
        Some(user) => axum::Json(Me {
            email: user.email,
            first_name: user.first_name,
            last_name: user.last_name,
            role: user.role.to_string(),
        })
        .into_response(),
        None => StatusCode::UNAUTHORIZED.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains() {
        assert!(domain_allowed("a@cashify.in", "cashify.in"));
        assert!(domain_allowed("A@Cashify.IN", " @cashify.in , other.com"));
        assert!(domain_allowed("a@other.com", "cashify.in,other.com"));
        assert!(!domain_allowed("a@cashify.in.evil.com", "cashify.in"));
        assert!(!domain_allowed("a@evilcashify.in", "cashify.in"));
        assert!(!domain_allowed("@cashify.in", "cashify.in"));
        assert!(!domain_allowed("no-at-sign", "cashify.in"));
        assert!(domain_allowed("a@gmail.com", ""));
    }

    #[test]
    fn session_id_fits_the_sessions_table() {
        assert!(generate_random_string(SESSION_ID_LEN).len() <= 36);
    }
}
