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

//! Built-in roles for the open-source build (Cashify fork).
//!
//! The OSS build has no OpenFGA, so every signed-in user could do everything. This gives the
//! three built-in roles a fixed meaning, decided from the request method and path alone:
//!
//! - `admin` / `root`: everything (unchanged).
//! - `editor`: everything except managing people, access and organization settings.
//! - `viewer` / `user`: read only — GET requests and the POST endpoints that only query data.
//!
//! Every role may update its own profile (`PUT .../users/{own email}`), e.g. to change password.

use config::meta::user::UserRole;

/// Last path segments of POST endpoints that only read data (search, values, context).
const READ_ONLY_POST_SEGMENTS: &[&str] = &[
    "_search",
    "_search_partition",
    "_search_multi",
    "_search_multi_stream",
    "_search_partition_multi",
    "_search_stream",
    "_values",
    "_values_stream",
    "_around",
    "_around_multi",
    "_search_history",
];

/// Prometheus-compatible query endpoints, which Grafana and the UI call with POST.
const PROMETHEUS_READ_SEGMENTS: &[&str] = &[
    "query",
    "query_range",
    "query_exemplars",
    "series",
    "labels",
    "format_query",
];

/// Trace and profile lookups under `/{org}/{stream}/traces/...` and `/profiles/...`.
const TRACE_READ_SEGMENTS: &[&str] = &[
    "latest",
    "latest_stream",
    "dag",
    "details",
    "session",
    "time_range",
    "user",
];
const PROFILE_READ_SEGMENTS: &[&str] = &["diff", "merge", "meta", "series", "tag_values"];

/// Areas only an admin may change: people, access, and organization-wide settings.
const ADMIN_ONLY_AREAS: &[&str] = &[
    "users",
    "all_users",
    "service_accounts",
    "roles",
    "groups",
    "invites",
    "organizations",
    "settings",
    "passcode",
    "rumtoken",
    "ingestion-tokens",
    "cipher_keys",
    "domain_management",
    "ratelimit",
    "billing_group",
    "org_cleanup_tasks",
    "password_complexity",
    "license",
    "_license",
    "access_roles",
];

/// Key-value entry that holds the access roles (`openobserve_core::oss_access::KV_KEY`); it is
/// managed through `access_roles` only.
const ACCESS_KV_KEY: &str = "oss_access_control";

/// Whether `role` may make this request. `path` is the routed path without the leading slash
/// and without the `/api` prefix, e.g. `default/_search` or `v2/default/alerts`.
pub fn is_allowed(role: &UserRole, method: &str, path: &str, user_email: &str) -> bool {
    match role {
        UserRole::Root | UserRole::Admin | UserRole::ServiceAccount | UserRole::SreAgent => true,
        // not even to read: the roles say who may see what
        _ if is_access_store(path) => false,
        UserRole::Editor => {
            is_read(method, path)
                || is_own_profile_update(method, path, user_email)
                || !is_admin_area(path)
        }
        UserRole::Viewer | UserRole::User => {
            is_read(method, path) || is_own_profile_update(method, path, user_email)
        }
    }
}

fn segments(path: &str) -> Vec<&str> {
    path.trim_matches('/').split('/').filter(|s| !s.is_empty()).collect()
}

/// A request that cannot change anything.
pub fn is_read(method: &str, path: &str) -> bool {
    match method.to_ascii_uppercase().as_str() {
        "GET" | "HEAD" | "OPTIONS" => true,
        "POST" => is_read_only_post(path),
        _ => false,
    }
}

fn is_read_only_post(path: &str) -> bool {
    let segs = segments(path);
    let Some(last) = segs.last().copied() else {
        return false;
    };
    if READ_ONLY_POST_SEGMENTS.contains(&last) {
        return true;
    }
    if segs.contains(&"prometheus") && PROMETHEUS_READ_SEGMENTS.contains(&last) {
        return true;
    }
    if segs.contains(&"traces") && TRACE_READ_SEGMENTS.contains(&last) {
        return true;
    }
    segs.contains(&"profiles") && PROFILE_READ_SEGMENTS.contains(&last)
}

/// The resource area a path addresses: the segment after the org (`v2/{org}/{area}` for v2
/// routes), or the first segment for routes that name no org (e.g. `organizations`).
fn area(path: &str) -> Option<&str> {
    let segs = segments(path);
    match segs.as_slice() {
        ["v2", _org, area, ..] => Some(area),
        [first, ..] if ADMIN_ONLY_AREAS.contains(first) => Some(first),
        [_org, area, ..] => Some(area),
        _ => None,
    }
}

/// `{org}/kv/oss_access_control` and `{org}/access_roles...`.
fn is_access_store(path: &str) -> bool {
    match segments(path).as_slice() {
        [_org, "kv", key] => key.eq_ignore_ascii_case(ACCESS_KV_KEY),
        [_org, "access_roles", ..] => true,
        _ => false,
    }
}

fn is_admin_area(path: &str) -> bool {
    // `{org}/{stream}/_json`, `_multi`, `_values`... act on a stream's data, even when the
    // stream is named like an admin area (a stream called `users`).
    let segs = segments(path);
    if segs.len() >= 3 && segs.last().is_some_and(|s| s.starts_with('_')) {
        return false;
    }
    area(path).is_some_and(|a| ADMIN_ONLY_AREAS.contains(&a))
}

/// `PUT {org}/users/{email}` for the caller's own email: change own name or password.
fn is_own_profile_update(method: &str, path: &str, user_email: &str) -> bool {
    if !method.eq_ignore_ascii_case("PUT") || user_email.is_empty() {
        return false;
    }
    let segs = segments(path);
    matches!(segs.as_slice(), [.., "users", email] if email.eq_ignore_ascii_case(user_email))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: &str = "me@cashify.in";

    fn allowed(role: UserRole, method: &str, path: &str) -> bool {
        is_allowed(&role, method, path, ME)
    }

    #[test]
    fn admin_and_root_can_do_everything() {
        for role in [UserRole::Root, UserRole::Admin] {
            assert!(allowed(role.clone(), "DELETE", "default/users/x@cashify.in"));
            assert!(allowed(role.clone(), "POST", "default/dashboards"));
            assert!(allowed(role, "PUT", "default/settings"));
        }
    }

    #[test]
    fn viewer_can_read_and_query() {
        let v = || UserRole::Viewer;
        assert!(allowed(v(), "GET", "default/dashboards"));
        assert!(allowed(v(), "GET", "default/streams"));
        assert!(allowed(v(), "POST", "default/_search"));
        assert!(allowed(v(), "POST", "default/_search_partition"));
        assert!(allowed(v(), "POST", "default/_search_stream"));
        assert!(allowed(v(), "POST", "default/k8s_logs/_values"));
        assert!(allowed(v(), "POST", "default/k8s_logs/_around"));
        assert!(allowed(v(), "POST", "default/prometheus/api/v1/query_range"));
        assert!(allowed(v(), "POST", "default/prometheus/api/v1/series"));
        assert!(allowed(v(), "POST", "default/default/traces/latest"));
    }

    #[test]
    fn viewer_cannot_write() {
        let v = || UserRole::Viewer;
        assert!(!allowed(v(), "POST", "default/dashboards"));
        assert!(!allowed(v(), "PUT", "default/dashboards/123"));
        assert!(!allowed(v(), "DELETE", "default/dashboards/123"));
        assert!(!allowed(v(), "POST", "v2/default/alerts"));
        assert!(!allowed(v(), "POST", "default/k8s_logs/_json"));
        assert!(!allowed(v(), "POST", "default/_bulk"));
        assert!(!allowed(v(), "POST", "default/users"));
        assert!(!allowed(v(), "PATCH", "default/streams/k8s_logs/settings"));
        // Datadog ingestion is a POST to .../api/v2/series: "series" alone must not unlock it.
        assert!(!allowed(v(), "POST", "default/api/v2/series"));
    }

    #[test]
    fn editor_edits_content_but_not_access() {
        let e = || UserRole::Editor;
        assert!(allowed(e(), "POST", "default/dashboards"));
        assert!(allowed(e(), "PUT", "default/dashboards/123"));
        assert!(allowed(e(), "DELETE", "default/dashboards/123"));
        assert!(allowed(e(), "POST", "v2/default/alerts"));
        assert!(allowed(e(), "PUT", "default/streams/k8s_logs/settings"));
        assert!(allowed(e(), "POST", "default/functions"));
        assert!(allowed(e(), "POST", "default/k8s_logs/_json"));
        // a stream that happens to be named like an admin area is still a stream
        assert!(allowed(e(), "POST", "default/users/_json"));

        assert!(!allowed(e(), "POST", "default/users"));
        assert!(!allowed(e(), "PUT", "default/users/other@cashify.in"));
        assert!(!allowed(e(), "DELETE", "default/users/other@cashify.in"));
        assert!(!allowed(e(), "POST", "default/service_accounts"));
        assert!(!allowed(e(), "POST", "default/settings"));
        assert!(!allowed(e(), "PUT", "default/passcode"));
        assert!(!allowed(e(), "PUT", "default/rumtoken"));
        assert!(!allowed(e(), "POST", "organizations"));
        assert!(!allowed(e(), "POST", "v2/default/roles"));
        // reading the user list is fine
        assert!(allowed(e(), "GET", "default/users"));
    }

    #[test]
    fn access_roles_are_for_admins_only() {
        for role in [UserRole::Viewer, UserRole::Editor, UserRole::User] {
            for method in ["GET", "PUT", "POST", "DELETE"] {
                assert!(!allowed(role.clone(), method, "default/kv/oss_access_control"));
                assert!(!allowed(role.clone(), method, "default/access_roles"));
                assert!(!allowed(role.clone(), method, "default/access_roles/users/x@cashify.in"));
            }
            // other keys are unchanged
            assert!(allowed(role.clone(), "GET", "default/kv/something"));
        }
        assert!(allowed(UserRole::Editor, "PUT", "default/kv/something"));
        assert!(allowed(UserRole::Admin, "PUT", "default/access_roles"));
        assert!(allowed(UserRole::Admin, "GET", "default/kv/oss_access_control"));
    }

    #[test]
    fn everyone_may_update_own_profile_only() {
        for role in [UserRole::Viewer, UserRole::Editor, UserRole::User] {
            assert!(allowed(role.clone(), "PUT", "default/users/me@cashify.in"));
            assert!(allowed(role.clone(), "PUT", "default/users/ME@Cashify.in"));
            assert!(!allowed(role, "PUT", "default/users/other@cashify.in"));
        }
    }
}
