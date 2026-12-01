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

//! Server-side sessions created by Google sign-in (Cashify fork).

/// Value prefix of a Google session in the sessions table: `google-sso:<email>`.
pub const SSO_SESSION_VALUE_PREFIX: &str = "google-sso:";
/// `access_token` prefix in the `auth_tokens` cookie: `Sso <session id>`.
pub const SSO_TOKEN_PREFIX: &str = "Sso ";
/// Stands in for the password once a live Google session has been checked. It only counts when
/// the validator itself resolved the session (`from_session`), never from a client header.
pub const SSO_VERIFIED_PASSWORD: &str = "\u{0}google-sso-session-verified\u{0}";

/// The email a live (unexpired) Google session belongs to.
pub async fn session_email(session_id: &str) -> Option<String> {
    if session_id.is_empty() {
        return None;
    }
    let value = db::session::get(session_id).await.ok()?;
    value
        .strip_prefix(SSO_SESSION_VALUE_PREFIX)
        .map(str::to_string)
}
