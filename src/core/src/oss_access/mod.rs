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

//! Access roles for the OSS build (Cashify fork).
//!
//! The built-in roles (`auth::oss_rbac`) only say what kind of action a user may take. An access
//! role says which data: which streams, which services inside a shared stream, and which
//! dashboard folders. A non-admin user who is given one or more access roles is restricted to
//! their union; admins and root are never restricted.
//!
//! - Streams: allowed by type and name pattern (`*` wildcard).
//! - Services: a stream rule may list services. Queries on that stream then only return rows
//!   whose service field (`ZO_ACCESS_SERVICE_FIELD`, default `service_name`) is one of them. This
//!   is how one traces stream or one metric stream is shared safely between teams.
//! - Dashboard folders: allowed by folder name pattern, to view or to edit.
//!
//! Everything is kept in one document per organization in the key-value store, which is already
//! replicated to every node. Enforcement is in the HTTP layer (`scope_middleware`), with this
//! module doing the decisions so they can be tested without a server.

pub mod promql;
pub mod request;
pub mod sql;

use std::{
    collections::BTreeMap,
    sync::{Arc, LazyLock},
};

use config::meta::user::UserRole;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

/// Key of the access document in the per-org key-value store. Non-admins may not read or write
/// it through the `/kv` API (see `auth::oss_rbac`).
pub const KV_KEY: &str = "oss_access_control";

/// Stream types an access rule may name.
pub const STREAM_TYPES: &[&str] = &["logs", "metrics", "traces", "enrichment_tables", "metadata"];

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamRule {
    /// `logs`, `metrics`, `traces`, ... or `*` for every type.
    #[serde(rename = "type", default = "any")]
    pub stream_type: String,
    /// Stream name, `*` matches any run of characters.
    pub name: String,
    /// Only rows of these services; empty means every row of the stream.
    #[serde(default)]
    pub services: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderRule {
    /// Dashboard folder name, `*` matches any run of characters.
    pub name: String,
    /// May create, change and delete dashboards in the folder; otherwise view only.
    #[serde(default)]
    pub edit: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessRole {
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub streams: Vec<StreamRule>,
    #[serde(default)]
    pub folders: Vec<FolderRule>,
}

/// Everything stored for one organization.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessDoc {
    #[serde(default)]
    pub roles: BTreeMap<String, AccessRole>,
    /// Lower-cased user email to the access roles the user holds.
    #[serde(default)]
    pub users: BTreeMap<String, Vec<String>>,
}

fn any() -> String {
    "*".to_string()
}

/// What a user may read of one stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamAccess {
    Denied,
    /// Every row.
    All,
    /// Only rows of these services (never empty).
    Services(Vec<String>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum FolderAccess {
    None,
    View,
    Edit,
}

/// The union of a user's access roles.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scope {
    pub streams: Vec<StreamRule>,
    pub folders: Vec<FolderRule>,
}

/// `*` matches any run of characters; everything else must match exactly, ignoring case.
pub fn glob_match(pattern: &str, value: &str) -> bool {
    let pattern = pattern.to_lowercase();
    let value = value.to_lowercase();
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == value;
    }
    let mut rest = value.as_str();
    for (i, part) in parts.iter().enumerate() {
        if i == 0 {
            let Some(r) = rest.strip_prefix(part) else {
                return false;
            };
            rest = r;
        } else if i == parts.len() - 1 {
            return rest.ends_with(part);
        } else if let Some(at) = rest.find(part) {
            rest = &rest[at + part.len()..];
        } else {
            return false;
        }
    }
    true
}

fn type_matches(rule_type: &str, stream_type: &str) -> bool {
    rule_type.is_empty() || rule_type == "*" || rule_type.eq_ignore_ascii_case(stream_type)
}

fn merge(rules: impl Iterator<Item = impl AsRef<[String]>>) -> StreamAccess {
    let mut matched = false;
    let mut services: Vec<String> = Vec::new();
    for rule_services in rules {
        matched = true;
        let rule_services = rule_services.as_ref();
        if rule_services.is_empty() {
            return StreamAccess::All;
        }
        for s in rule_services {
            if !services.contains(s) {
                services.push(s.clone());
            }
        }
    }
    if !matched {
        StreamAccess::Denied
    } else {
        services.sort();
        StreamAccess::Services(services)
    }
}

impl Scope {
    /// Access to one stream: the most generous of the rules that match it.
    pub fn stream(&self, stream_type: &str, name: &str) -> StreamAccess {
        merge(
            self.streams
                .iter()
                .filter(|r| type_matches(&r.stream_type, stream_type) && glob_match(&r.name, name))
                .map(|r| &r.services),
        )
    }

    /// Access to every stream of a type at once, for queries that name no stream. Only rules
    /// whose name is exactly `*` count.
    pub fn whole_type(&self, stream_type: &str) -> StreamAccess {
        merge(
            self.streams
                .iter()
                .filter(|r| type_matches(&r.stream_type, stream_type) && r.name.trim() == "*")
                .map(|r| &r.services),
        )
    }

    pub fn folder(&self, folder_name: &str) -> FolderAccess {
        self.folders
            .iter()
            .filter(|r| glob_match(&r.name, folder_name))
            .map(|r| if r.edit { FolderAccess::Edit } else { FolderAccess::View })
            .max()
            .unwrap_or(FolderAccess::None)
    }

    /// May edit dashboards in at least one folder.
    pub fn edits_any_folder(&self) -> bool {
        self.folders.iter().any(|r| r.edit)
    }
}

impl AccessDoc {
    /// The restriction for a user, or `None` when the user is not restricted.
    /// `default_deny`: a non-admin without any access role sees no data at all.
    pub fn scope_for(&self, email: &str, role: &UserRole, default_deny: bool) -> Option<Scope> {
        if !matches!(role, UserRole::Editor | UserRole::Viewer | UserRole::User) {
            return None;
        }
        let names = self.users.get(&email.to_lowercase());
        let Some(names) = names.filter(|n| !n.is_empty()) else {
            return default_deny.then(Scope::default);
        };
        let mut scope = Scope::default();
        // A role that was deleted while still assigned grants nothing.
        for role in names.iter().filter_map(|n| self.roles.get(n)) {
            scope.streams.extend(role.streams.iter().cloned());
            scope.folders.extend(role.folders.iter().cloned());
        }
        Some(scope)
    }

    /// Check a document before it is stored. Service names end up inside SQL and PromQL, so they
    /// are limited to characters that need no escaping in either.
    pub fn validate(&self) -> Result<(), String> {
        for (name, role) in &self.roles {
            if name.is_empty()
                || name.len() > 64
                || !name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            {
                return Err(format!(
                    "role name '{name}': use 1-64 letters, digits, '_', '-' or '.'"
                ));
            }
            for rule in &role.streams {
                if rule.name.trim().is_empty() {
                    return Err(format!("role '{name}': a stream rule has no stream name"));
                }
                let t = rule.stream_type.as_str();
                if !(t.is_empty() || t == "*" || STREAM_TYPES.contains(&t)) {
                    return Err(format!("role '{name}': unknown stream type '{t}'"));
                }
                for service in &rule.services {
                    if service.is_empty()
                        || service.len() > 128
                        || !service.chars().all(|c| {
                            c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '/')
                        })
                    {
                        return Err(format!(
                            "role '{name}': service '{service}': use letters, digits, '_', '-', '.', ':' or '/'"
                        ));
                    }
                }
            }
            for rule in &role.folders {
                if rule.name.trim().is_empty() {
                    return Err(format!("role '{name}': a folder rule has no folder name"));
                }
            }
        }
        for (email, roles) in &self.users {
            if email != &email.to_lowercase() || !email.contains('@') {
                return Err(format!("user '{email}': expected a lower-case email"));
            }
            if let Some(missing) = roles.iter().find(|r| !self.roles.contains_key(*r)) {
                return Err(format!("user '{email}': role '{missing}' does not exist"));
            }
        }
        Ok(())
    }
}

/// Parsed documents, keyed by org, kept only while the stored bytes are unchanged.
static PARSED: LazyLock<RwLock<BTreeMap<String, (bytes::Bytes, Arc<AccessDoc>)>>> =
    LazyLock::new(|| RwLock::new(BTreeMap::new()));

/// The access document of an organization; empty when none was ever saved.
pub async fn load(org_id: &str) -> Arc<AccessDoc> {
    let Ok(raw) = db::kv::get(org_id, KV_KEY).await else {
        return Arc::new(AccessDoc::default());
    };
    if let Some((cached_raw, doc)) = PARSED.read().get(org_id)
        && cached_raw == &raw
    {
        return doc.clone();
    }
    let doc = match serde_json::from_slice::<AccessDoc>(&raw) {
        Ok(doc) => Arc::new(doc),
        Err(e) => {
            // Saved documents are validated first, so this means the stored value was damaged.
            // Nobody is restricted by an empty document unless default-deny is on, so log loudly.
            log::error!("[oss-access] access document of org {org_id} is not valid JSON: {e}");
            Arc::new(AccessDoc::default())
        }
    };
    PARSED
        .write()
        .insert(org_id.to_string(), (raw, doc.clone()));
    doc
}

pub async fn save(org_id: &str, doc: &AccessDoc) -> Result<(), String> {
    doc.validate()?;
    let raw = serde_json::to_vec(doc).map_err(|e| e.to_string())?;
    db::kv::set(org_id, KV_KEY, raw.into())
        .await
        .map_err(|e| e.to_string())
}

/// The restriction that applies to a signed-in user in an organization, if any.
pub async fn scope_for_user(org_id: &str, email: &str, role: &UserRole) -> Option<Scope> {
    if !matches!(role, UserRole::Editor | UserRole::Viewer | UserRole::User) {
        return None;
    }
    let cfg = config::get_config();
    load(org_id)
        .await
        .scope_for(email, role, cfg.auth.access_default_deny)
}

pub fn service_field() -> String {
    config::get_config().auth.access_service_field.clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(t: &str, name: &str, services: &[&str]) -> StreamRule {
        StreamRule {
            stream_type: t.to_string(),
            name: name.to_string(),
            services: services.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn glob() {
        assert!(glob_match("*", "anything"));
        assert!(glob_match("jarvis_el", "jarvis_el"));
        assert!(glob_match("Jarvis_EL", "jarvis_el"));
        assert!(glob_match("jarvis*", "jarvis_el"));
        assert!(glob_match("*_el", "jarvis_el"));
        assert!(glob_match("ttl_*_v*", "ttl_pdd_v6"));
        assert!(!glob_match("jarvis", "jarvis_el"));
        assert!(!glob_match("jarvis*", "x_jarvis_el"));
        assert!(!glob_match("*_el", "jarvis_elx"));
        assert!(!glob_match("a*b*c", "acb"));
        assert!(glob_match("a*b*c", "a1b2c"));
    }

    #[test]
    fn stream_access_is_the_most_generous_matching_rule() {
        let scope = Scope {
            streams: vec![
                rule("logs", "jarvis_el", &[]),
                rule("traces", "default", &["jarvis-el"]),
                rule("traces", "def*", &["deviceiq"]),
                rule("metrics", "*", &["jarvis-el"]),
            ],
            folders: vec![],
        };
        assert_eq!(scope.stream("logs", "jarvis_el"), StreamAccess::All);
        assert_eq!(scope.stream("logs", "other"), StreamAccess::Denied);
        assert_eq!(scope.stream("traces", "jarvis_el"), StreamAccess::Denied);
        assert_eq!(
            scope.stream("traces", "default"),
            StreamAccess::Services(vec!["deviceiq".to_string(), "jarvis-el".to_string()])
        );
        assert_eq!(
            scope.stream("metrics", "hikaricp_connections"),
            StreamAccess::Services(vec!["jarvis-el".to_string()])
        );
        assert_eq!(
            scope.whole_type("metrics"),
            StreamAccess::Services(vec!["jarvis-el".to_string()])
        );
        assert_eq!(scope.whole_type("traces"), StreamAccess::Denied);
        assert_eq!(scope.whole_type("logs"), StreamAccess::Denied);
    }

    #[test]
    fn an_unfiltered_rule_wins_over_a_filtered_one() {
        let scope = Scope {
            streams: vec![rule("*", "default", &["a"]), rule("traces", "default", &[])],
            folders: vec![],
        };
        assert_eq!(scope.stream("traces", "default"), StreamAccess::All);
        assert_eq!(
            scope.stream("logs", "default"),
            StreamAccess::Services(vec!["a".to_string()])
        );
    }

    #[test]
    fn folder_access() {
        let scope = Scope {
            streams: vec![],
            folders: vec![
                FolderRule {
                    name: "Jarvis*".to_string(),
                    edit: false,
                },
                FolderRule {
                    name: "jarvis team".to_string(),
                    edit: true,
                },
            ],
        };
        assert_eq!(scope.folder("Jarvis Team"), FolderAccess::Edit);
        assert_eq!(scope.folder("jarvis shared"), FolderAccess::View);
        assert_eq!(scope.folder("default"), FolderAccess::None);
        assert!(scope.edits_any_folder());
    }

    fn doc() -> AccessDoc {
        let mut doc = AccessDoc::default();
        doc.roles.insert(
            "jarvis".to_string(),
            AccessRole {
                description: String::new(),
                streams: vec![rule("logs", "jarvis_el", &[])],
                folders: vec![],
            },
        );
        doc.users
            .insert("owner@cashify.in".to_string(), vec!["jarvis".to_string()]);
        doc
    }

    #[test]
    fn only_non_admins_with_a_role_are_restricted() {
        let doc = doc();
        assert!(doc.scope_for("owner@cashify.in", &UserRole::Admin, true).is_none());
        assert!(doc.scope_for("owner@cashify.in", &UserRole::Root, true).is_none());
        let scope = doc
            .scope_for("Owner@Cashify.in", &UserRole::Viewer, false)
            .unwrap();
        assert_eq!(scope.stream("logs", "jarvis_el"), StreamAccess::All);
        // no role: unrestricted unless default-deny is on, then nothing at all
        assert!(doc.scope_for("x@cashify.in", &UserRole::Viewer, false).is_none());
        let none = doc.scope_for("x@cashify.in", &UserRole::Editor, true).unwrap();
        assert_eq!(none.stream("logs", "jarvis_el"), StreamAccess::Denied);
    }

    #[test]
    fn a_deleted_role_grants_nothing() {
        let mut doc = doc();
        doc.roles.clear();
        let scope = doc
            .scope_for("owner@cashify.in", &UserRole::Viewer, false)
            .unwrap();
        assert_eq!(scope.stream("logs", "jarvis_el"), StreamAccess::Denied);
    }

    #[test]
    fn validation() {
        assert!(doc().validate().is_ok());

        let mut bad = doc();
        bad.roles.get_mut("jarvis").unwrap().streams[0].services = vec!["a' OR '1'='1".to_string()];
        assert!(bad.validate().is_err());

        let mut bad = doc();
        bad.roles.get_mut("jarvis").unwrap().streams[0].services = vec!["a\"b".to_string()];
        assert!(bad.validate().is_err());

        let mut bad = doc();
        bad.users
            .insert("x@cashify.in".to_string(), vec!["missing".to_string()]);
        assert!(bad.validate().is_err());

        let mut bad = doc();
        bad.users.insert("X@cashify.in".to_string(), vec![]);
        assert!(bad.validate().is_err());

        let mut bad = doc();
        bad.roles.insert("bad name".to_string(), AccessRole::default());
        assert!(bad.validate().is_err());

        let mut bad = doc();
        bad.roles.get_mut("jarvis").unwrap().streams[0].stream_type = "tables".to_string();
        assert!(bad.validate().is_err());
    }
}
