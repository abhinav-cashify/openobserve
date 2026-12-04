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

//! What an API request reads, and how to apply an access scope to it.
//!
//! A restricted user may only call what [`classify`] recognises. Anything else is
//! [`Target::Closed`]: an endpoint this code does not understand could return data the user may
//! not see, so it is refused rather than let through.

use config::utils::base64;
use serde_json::Value;

use super::{Scope, StreamAccess, promql::authorize_promql, sql};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Prom {
    /// `query`, `query_range`, `query_exemplars`: a PromQL expression in `query`.
    Query,
    /// `series`, `labels`, `label/{name}/values`: an optional selector in `match[]`.
    Selector,
    /// `metadata`: names and help texts of all metrics.
    Metadata,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// Returns no stream data; reading is fine, changing is not.
    Open,
    /// The user's own things (saved views, short links, own profile): any method.
    OpenWrite,
    /// `_search` and friends: `query.sql` in a JSON body.
    Search,
    /// `_search_multi` and friends: a `sql` list in a JSON body.
    SearchMulti,
    /// `_values_stream`: `sql` and `stream_name` in a JSON body.
    ValuesStream,
    /// `{stream}/_values`, `{stream}/_around`: an optional full query in `sql`.
    StreamQuery { stream: String },
    /// `{streams}/_around_multi`.
    AroundMulti { streams: Vec<String> },
    /// Trace lists: a WHERE fragment in `filter`.
    TraceList { stream: String },
    /// One trace or session by id.
    TraceById { stream: String },
    Prom(Prom),
    /// `streams/{stream}/schema`.
    Schema { stream: String },
    /// `streams`: the response is cut down to the streams in scope.
    StreamList,
    /// `v2/{org}/folders/dashboards`: the response is cut down to the folders in scope.
    FolderList,
    Folder { id: String },
    FolderByName { name: String },
    /// `dashboards`: filtered where the list is built (`dashboards::filter_permitted_dashboards`).
    DashboardList,
    /// New dashboard in the folder named by the `folder` parameter.
    DashboardCreate,
    Dashboard { id: String, write: bool },
    /// Not available to a restricted user.
    Closed,
}

fn is_read(method: &str) -> bool {
    matches!(method.to_ascii_uppercase().as_str(), "GET" | "HEAD" | "OPTIONS")
}

/// Areas (the path segment after the org) that return no stream data when read.
const OPEN_AREAS: &[&str] = &[
    "config",
    "license",
    "announcements",
    "summary",
    "settings",
    "users",
    "functions",
    "organizations",
    "clusters",
    "query_functions",
];

/// Areas holding only the user's own saved queries and links.
const OPEN_WRITE_AREAS: &[&str] = &["savedviews", "short"];

/// Classify a request. `path` is the request path with or without the leading `/api`.
pub fn classify(method: &str, path: &str, own_email: &str) -> Target {
    let segs: Vec<&str> = path
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    let segs = match segs.as_slice() {
        ["api", rest @ ..] => rest,
        all => all,
    };
    let read = is_read(method);
    let post = method.eq_ignore_ascii_case("POST");
    let s = |v: &&str| v.to_string();

    match segs {
        // ---- v2 routes: only dashboard folders
        ["v2", _org, "folders", "dashboards"] if read => Target::FolderList,
        ["v2", _org, "folders", "dashboards", "name", name] if read => {
            Target::FolderByName { name: s(name) }
        }
        ["v2", _org, "folders", "dashboards", id] if read => Target::Folder { id: s(id) },
        ["v2", ..] => Target::Closed,

        // ---- search
        [_org, "_search" | "_search_stream" | "_search_partition" | "result_schema"] if post => {
            Target::Search
        }
        [_org, "_search_multi" | "_search_multi_stream" | "_search_partition_multi"] if post => {
            Target::SearchMulti
        }
        [_org, "_values_stream"] if post => Target::ValuesStream,

        // ---- prometheus
        [_org, "prometheus", "api", "v1", "query" | "query_range" | "query_exemplars"]
            if read || post =>
        {
            Target::Prom(Prom::Query)
        }
        [_org, "prometheus", "api", "v1", "series" | "labels"] if read || post => {
            Target::Prom(Prom::Selector)
        }
        [_org, "prometheus", "api", "v1", "label", _name, "values"] if read => {
            Target::Prom(Prom::Selector)
        }
        [_org, "prometheus", "api", "v1", "metadata"] if read => Target::Prom(Prom::Metadata),
        [_org, "prometheus", "api", "v1", "format_query"] if read || post => Target::Open,
        [_org, "prometheus", ..] => Target::Closed,

        // ---- streams
        [_org, "streams"] if read => Target::StreamList,
        [_org, "streams", stream, "schema"] if read => Target::Schema { stream: s(stream) },
        [_org, "streams", ..] => Target::Closed,

        // ---- dashboards
        [_org, "dashboards"] if read => Target::DashboardList,
        [_org, "dashboards"] if post => Target::DashboardCreate,
        [_org, "dashboards", "move" | "bulk", ..] => Target::Closed,
        [_org, "dashboards", id] | [_org, "dashboards", id, "panels" | "annotations", ..] => {
            Target::Dashboard {
                id: s(id),
                write: !read,
            }
        }
        // public links and anything new: a public link is served without the viewer's scope
        [_org, "dashboards", ..] => Target::Closed,
        [_org, "folders", ..] => Target::Closed,

        // ---- own profile
        [_org, "users", email]
            if method.eq_ignore_ascii_case("PUT")
                && !own_email.is_empty()
                && email.eq_ignore_ascii_case(own_email) =>
        {
            Target::OpenWrite
        }

        // ---- other areas by name. These come before the `{stream}/...` routes on purpose:
        // the router does the same, so a stream cannot be reached under these names.
        [_org, area, ..] if OPEN_WRITE_AREAS.contains(area) => Target::OpenWrite,
        [_org, area, ..] if OPEN_AREAS.contains(area) => {
            if read {
                Target::Open
            } else {
                Target::Closed
            }
        }

        // ---- per-stream reads
        [_org, stream, "_values" | "_around"] if read => Target::StreamQuery { stream: s(stream) },
        [_org, streams, "_around_multi"] if read => Target::AroundMulti {
            streams: streams.split(',').map(|v| v.trim().to_string()).collect(),
        },
        [_org, stream, "traces", "latest" | "latest_stream" | "session" | "user"] if read => {
            Target::TraceList { stream: s(stream) }
        }
        [_org, stream, "traces", "time_range"] if read => Target::TraceById { stream: s(stream) },
        [_org, stream, "traces", "session", "details"] if read => {
            Target::TraceById { stream: s(stream) }
        }
        [_org, stream, "traces", _trace_id, "dag" | "details"] if read => {
            Target::TraceById { stream: s(stream) }
        }

        // ---- routes that name no org
        ["config" | "organizations" | "clusters" | "status" | "invites", ..] if read => Target::Open,

        _ => Target::Closed,
    }
}

/// Split `a=1&b=2` into decoded pairs.
pub fn parse_query(query: &str) -> Vec<(String, String)> {
    url::form_urlencoded::parse(query.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

/// A parameter that decides what is read and is given more than once. The check here and the
/// handler could then each pick a different one, so such a request is refused.
pub fn repeated_param(pairs: &[(String, String)]) -> Option<&'static str> {
    ["type", "sql", "filter", "folder"]
        .into_iter()
        .find(|name| pairs.iter().filter(|(k, _)| k == name).count() > 1)
}

pub fn build_query(pairs: &[(String, String)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

pub fn param<'a>(pairs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

fn set_param(pairs: &mut Vec<(String, String)>, name: &str, value: String) {
    pairs.retain(|(k, _)| k != name);
    pairs.push((name.to_string(), value));
}

/// Stream type named by the `type` parameter; logs when absent, as the handlers do.
pub fn stream_type_param(pairs: &[(String, String)]) -> String {
    param(pairs, "type")
        .filter(|t| !t.is_empty())
        .unwrap_or("logs")
        .to_ascii_lowercase()
}

/// Everything the decisions below need to know about the caller and the org.
pub struct Ctx<'a> {
    pub scope: &'a Scope,
    pub service_field: &'a str,
}

impl Ctx<'_> {
    fn sql(&self, sql: &str, default_type: &str) -> Result<String, String> {
        sql::authorize_sql(sql, default_type, self.scope, self.service_field)
    }

    /// VRL can look rows up in enrichment tables, which no SQL rule sees.
    fn vrl(&self, source: Option<&str>) -> Result<(), String> {
        let Some(source) = source.filter(|s| !s.trim().is_empty()) else {
            return Ok(());
        };
        if self.scope.whole_type("enrichment_tables") == StreamAccess::All {
            return Ok(());
        }
        // The function body may be base64 (the URL-safe form the handlers read); check both.
        let decoded = base64::decode_url(source).unwrap_or_default();
        if [source, decoded.as_str()]
            .iter()
            .any(|text| text.contains("enrichment_table"))
        {
            return Err(
                "functions that read enrichment tables are not available with restricted access"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// Authorize a query held in a JSON string. `encoded`: the string is base64 in the URL-safe
    /// form the handlers decode (`-`, `_` and `.` for `+`, `/` and `=`; the plain form reads
    /// the same way). Returns the new value when it changed.
    fn sql_value(
        &self,
        value: &str,
        encoded: bool,
        default_type: &str,
    ) -> Result<Option<String>, String> {
        let plain = if encoded {
            base64::decode_url(value).map_err(|_| "the query is not valid base64".to_string())?
        } else {
            value.to_string()
        };
        let authorized = self.sql(&plain, default_type)?;
        if authorized == plain {
            return Ok(None);
        }
        Ok(Some(if encoded {
            base64::encode_url(&authorized)
        } else {
            authorized
        }))
    }

    /// `_search`, `_search_stream`, `_search_partition`, `result_schema`.
    /// Returns the body to forward when it had to change.
    pub fn search_body(&self, body: &[u8], default_type: &str) -> Result<Option<Vec<u8>>, String> {
        let mut json: Value =
            serde_json::from_slice(body).map_err(|_| "the request body is not JSON".to_string())?;
        let encoded = json.get("encoding").and_then(Value::as_str) == Some("base64");
        let query = json
            .get_mut("query")
            .and_then(Value::as_object_mut)
            .ok_or("the request has no query")?;
        self.vrl(query.get("query_fn").and_then(Value::as_str))?;
        let sql = query
            .get("sql")
            .and_then(Value::as_str)
            .ok_or("the request has no query")?;
        let Some(new_sql) = self.sql_value(sql, encoded, default_type)? else {
            return Ok(None);
        };
        query.insert("sql".to_string(), Value::String(new_sql));
        Ok(Some(serde_json::to_vec(&json).map_err(|e| e.to_string())?))
    }

    /// `_search_multi`, `_search_multi_stream`, `_search_partition_multi`.
    pub fn search_multi_body(
        &self,
        body: &[u8],
        default_type: &str,
    ) -> Result<Option<Vec<u8>>, String> {
        let mut json: Value =
            serde_json::from_slice(body).map_err(|_| "the request body is not JSON".to_string())?;
        let encoded = json.get("encoding").and_then(Value::as_str) == Some("base64");
        self.vrl(json.get("query_fn").and_then(Value::as_str))?;
        let mut changed = false;
        let check = |text: &mut Value, changed: &mut bool| -> Result<(), String> {
            let sql = text.as_str().ok_or("a query is not text")?;
            if let Some(new_sql) = self.sql_value(sql, encoded, default_type)? {
                *text = Value::String(new_sql);
                *changed = true;
            }
            Ok(())
        };
        match json.get_mut("sql") {
            Some(Value::Array(items)) if !items.is_empty() => {
                for item in items.iter_mut() {
                    match item {
                        Value::String(_) => check(item, &mut changed)?,
                        Value::Object(map) => {
                            self.vrl(map.get("query_fn").and_then(Value::as_str))?;
                            let sql = map.get_mut("sql").ok_or("a query has no sql")?;
                            check(sql, &mut changed)?;
                        }
                        _ => return Err("a query is not text".to_string()),
                    }
                }
            }
            Some(text @ Value::String(_)) => check(text, &mut changed)?,
            _ => return Err("the request has no query".to_string()),
        }
        if !changed {
            return Ok(None);
        }
        Ok(Some(serde_json::to_vec(&json).map_err(|e| e.to_string())?))
    }

    /// `_values_stream`.
    pub fn values_stream_body(&self, body: &[u8]) -> Result<Option<Vec<u8>>, String> {
        let mut json: Value =
            serde_json::from_slice(body).map_err(|_| "the request body is not JSON".to_string())?;
        let stream = json
            .get("stream_name")
            .and_then(Value::as_str)
            .ok_or("the request names no stream")?
            .to_string();
        let stream_type = json
            .get("stream_type")
            .and_then(Value::as_str)
            .unwrap_or("logs")
            .to_ascii_lowercase();
        self.vrl(json.get("vrl_fn").and_then(Value::as_str))?;
        let access = self.scope.stream(&stream_type, &stream);
        if access == StreamAccess::Denied {
            return Err(format!(
                "you do not have access to the {stream_type} stream '{stream}'"
            ));
        }
        let sql = json.get("sql").and_then(Value::as_str).unwrap_or("");
        // The handler always reads `sql` as base64 and falls back to the whole stream when it
        // is empty or does not decode, so anything that does not decode is refused here.
        let new_sql = if sql.trim().is_empty() {
            match access {
                StreamAccess::Services(_) => Some(base64::encode_url(
                    &self.sql(&format!("SELECT * FROM \"{stream}\""), &stream_type)?,
                )),
                _ => None,
            }
        } else {
            self.sql_value(sql, true, &stream_type)?
        };
        let Some(new_sql) = new_sql else {
            return Ok(None);
        };
        json.as_object_mut()
            .ok_or("the request body is not an object")?
            .insert("sql".to_string(), Value::String(new_sql));
        Ok(Some(serde_json::to_vec(&json).map_err(|e| e.to_string())?))
    }

    /// `{stream}/_values`, `{stream}/_around`: the query the handler runs is the `sql`
    /// parameter (URL-safe base64) or, without it, the whole stream.
    /// Returns the query string to forward when it had to change.
    pub fn stream_query(&self, stream: &str, query: &str) -> Result<Option<String>, String> {
        let mut pairs = parse_query(query);
        let stream_type = stream_type_param(&pairs);
        let access = self.scope.stream(&stream_type, stream);
        if access == StreamAccess::Denied {
            return Err(format!(
                "you do not have access to the {stream_type} stream '{stream}'"
            ));
        }
        let given = param(&pairs, "sql").filter(|v| !v.is_empty());
        let new_sql = match given {
            Some(encoded) => {
                let plain = base64::decode_url(encoded)
                    .map_err(|_| "the query is not valid base64".to_string())?;
                let authorized = self.sql(&plain, &stream_type)?;
                (authorized != plain).then_some(authorized)
            }
            None => match access {
                StreamAccess::Services(_) => {
                    Some(self.sql(&format!("SELECT * FROM \"{stream}\""), &stream_type)?)
                }
                _ => None,
            },
        };
        let Some(new_sql) = new_sql else {
            return Ok(None);
        };
        set_param(&mut pairs, "sql", base64::encode_url(&new_sql));
        Ok(Some(build_query(&pairs)))
    }

    /// `{streams}/_around_multi`: only for streams the user may read in full.
    pub fn around_multi(&self, streams: &[String], query: &str) -> Result<(), String> {
        let stream_type = stream_type_param(&parse_query(query));
        for stream in streams {
            if self.scope.stream(&stream_type, stream) != StreamAccess::All {
                return Err(format!(
                    "you do not have full access to the {stream_type} stream '{stream}'"
                ));
            }
        }
        Ok(())
    }

    /// Trace lists: `filter` is a WHERE fragment on the traces stream.
    pub fn trace_list(&self, stream: &str, query: &str) -> Result<Option<String>, String> {
        let mut pairs = parse_query(query);
        let access = self.scope.stream("traces", stream);
        let services = match &access {
            StreamAccess::Denied => {
                return Err(format!(
                    "you do not have access to the traces stream '{stream}'"
                ));
            }
            StreamAccess::All => &[][..],
            StreamAccess::Services(services) => services.as_slice(),
        };
        let filter = param(&pairs, "filter").unwrap_or("");
        let new_filter = sql::restrict_filter(filter, services, self.service_field)?;
        if new_filter == filter {
            return Ok(None);
        }
        set_param(&mut pairs, "filter", new_filter);
        Ok(Some(build_query(&pairs)))
    }

    /// One trace by id: allowed with any access to the stream. A trace crosses services, and
    /// its id is only learnt from spans the user could already list.
    pub fn trace_by_id(&self, stream: &str) -> Result<(), String> {
        match self.scope.stream("traces", stream) {
            StreamAccess::Denied => Err(format!(
                "you do not have access to the traces stream '{stream}'"
            )),
            _ => Ok(()),
        }
    }

    pub fn schema(&self, stream: &str, query: &str) -> Result<(), String> {
        let stream_type = stream_type_param(&parse_query(query));
        match self.scope.stream(&stream_type, stream) {
            StreamAccess::Denied => Err(format!(
                "you do not have access to the {stream_type} stream '{stream}'"
            )),
            _ => Ok(()),
        }
    }

    /// PromQL endpoints. `pairs` is the query string or the form body.
    /// Returns the pairs to forward when they had to change.
    pub fn prom(
        &self,
        kind: &Prom,
        pairs: &[(String, String)],
        add_selector_if_missing: bool,
    ) -> Result<Option<Vec<(String, String)>>, String> {
        let mut out = pairs.to_vec();
        let mut changed = false;
        match kind {
            Prom::Metadata => {
                return match self.scope.whole_type("metrics") {
                    StreamAccess::Denied => {
                        Err("you do not have access to all metrics".to_string())
                    }
                    _ => Ok(None),
                };
            }
            Prom::Query => {
                for (key, value) in out.iter_mut().filter(|(k, _)| k == "query") {
                    let _ = key;
                    let authorized = authorize_promql(value, self.scope, self.service_field)?;
                    if &authorized != value {
                        *value = authorized;
                        changed = true;
                    }
                }
            }
            Prom::Selector => {
                let mut seen = false;
                for (_, value) in out.iter_mut().filter(|(k, _)| k == "match[]") {
                    seen = true;
                    let authorized = authorize_promql(value, self.scope, self.service_field)?;
                    if &authorized != value {
                        *value = authorized;
                        changed = true;
                    }
                }
                if !seen && add_selector_if_missing {
                    // No selector: the handler would look across every metric.
                    match self.scope.whole_type("metrics") {
                        StreamAccess::Denied => {
                            return Err(
                                "give a match[] selector; you do not have access to all metrics"
                                    .to_string(),
                            );
                        }
                        StreamAccess::All => {}
                        StreamAccess::Services(_) => {
                            let selector = authorize_promql(
                                "{__name__=~\".+\"}",
                                self.scope,
                                self.service_field,
                            )?;
                            out.push(("match[]".to_string(), selector));
                            changed = true;
                        }
                    }
                }
            }
        }
        Ok(changed.then_some(out))
    }

    /// Cut a `streams` list response down to the streams in scope.
    pub fn filter_stream_list(&self, body: &[u8]) -> Result<Vec<u8>, String> {
        let mut json: Value = serde_json::from_slice(body).map_err(|e| e.to_string())?;
        let list = json
            .get_mut("list")
            .and_then(Value::as_array_mut)
            .ok_or("unexpected stream list")?;
        list.retain(|item| {
            let name = item.get("name").and_then(Value::as_str).unwrap_or("");
            let stream_type = item.get("stream_type").and_then(Value::as_str).unwrap_or("");
            !name.is_empty() && self.scope.stream(stream_type, name) != StreamAccess::Denied
        });
        let total = list.len();
        if let Some(map) = json.as_object_mut()
            && map.contains_key("total")
        {
            map.insert("total".to_string(), Value::from(total));
        }
        serde_json::to_vec(&json).map_err(|e| e.to_string())
    }

    /// Cut a dashboard folder list response down to the folders in scope.
    pub fn filter_folder_list(&self, body: &[u8]) -> Result<Vec<u8>, String> {
        let mut json: Value = serde_json::from_slice(body).map_err(|e| e.to_string())?;
        let list = json
            .get_mut("list")
            .and_then(Value::as_array_mut)
            .ok_or("unexpected folder list")?;
        list.retain(|item| {
            let name = item.get("name").and_then(Value::as_str).unwrap_or("");
            !name.is_empty() && self.scope.folder(name) != super::FolderAccess::None
        });
        serde_json::to_vec(&json).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::{super::StreamRule, *};

    const ME: &str = "me@cashify.in";

    fn c(method: &str, path: &str) -> Target {
        classify(method, path, ME)
    }

    #[test]
    fn search_endpoints() {
        assert_eq!(c("POST", "api/default/_search"), Target::Search);
        assert_eq!(c("POST", "/api/default/_search_stream"), Target::Search);
        assert_eq!(c("POST", "default/_search_partition"), Target::Search);
        assert_eq!(c("POST", "default/result_schema"), Target::Search);
        assert_eq!(c("POST", "default/_search_multi"), Target::SearchMulti);
        assert_eq!(c("POST", "default/_search_multi_stream"), Target::SearchMulti);
        assert_eq!(c("POST", "default/_search_partition_multi"), Target::SearchMulti);
        assert_eq!(c("POST", "default/_values_stream"), Target::ValuesStream);
        assert_eq!(c("GET", "default/_search"), Target::Closed);
        assert_eq!(c("POST", "default/_search_history"), Target::Closed);
    }

    #[test]
    fn stream_endpoints() {
        let stream = || "jarvis_el".to_string();
        assert_eq!(
            c("GET", "default/jarvis_el/_values"),
            Target::StreamQuery { stream: stream() }
        );
        assert_eq!(
            c("GET", "default/jarvis_el/_around"),
            Target::StreamQuery { stream: stream() }
        );
        assert_eq!(
            c("GET", "default/a,b/_around_multi"),
            Target::AroundMulti {
                streams: vec!["a".to_string(), "b".to_string()]
            }
        );
        assert_eq!(
            c("GET", "default/default/traces/latest"),
            Target::TraceList {
                stream: "default".to_string()
            }
        );
        assert_eq!(
            c("GET", "default/default/traces/abc123/dag"),
            Target::TraceById {
                stream: "default".to_string()
            }
        );
        assert_eq!(
            c("GET", "default/streams/jarvis_el/schema"),
            Target::Schema { stream: stream() }
        );
        assert_eq!(c("GET", "default/streams"), Target::StreamList);
        // ingestion and stream changes
        assert_eq!(c("POST", "default/jarvis_el/_json"), Target::Closed);
        assert_eq!(c("POST", "default/_bulk"), Target::Closed);
        assert_eq!(c("PUT", "default/streams/jarvis_el/settings"), Target::Closed);
        assert_eq!(c("DELETE", "default/streams/jarvis_el"), Target::Closed);
        assert_eq!(c("GET", "default/jarvis_el/profiles/merge"), Target::Closed);
    }

    #[test]
    fn prometheus_endpoints() {
        let p = "default/prometheus/api/v1";
        assert_eq!(c("GET", &format!("{p}/query")), Target::Prom(Prom::Query));
        assert_eq!(c("POST", &format!("{p}/query_range")), Target::Prom(Prom::Query));
        assert_eq!(c("GET", &format!("{p}/series")), Target::Prom(Prom::Selector));
        assert_eq!(c("POST", &format!("{p}/labels")), Target::Prom(Prom::Selector));
        assert_eq!(
            c("GET", &format!("{p}/label/job/values")),
            Target::Prom(Prom::Selector)
        );
        assert_eq!(c("GET", &format!("{p}/metadata")), Target::Prom(Prom::Metadata));
        assert_eq!(c("GET", &format!("{p}/format_query")), Target::Open);
        assert_eq!(c("POST", &format!("{p}/write")), Target::Closed);
    }

    #[test]
    fn dashboards_and_folders() {
        assert_eq!(c("GET", "default/dashboards"), Target::DashboardList);
        assert_eq!(c("POST", "default/dashboards"), Target::DashboardCreate);
        assert_eq!(
            c("GET", "default/dashboards/123"),
            Target::Dashboard {
                id: "123".to_string(),
                write: false
            }
        );
        assert_eq!(
            c("PUT", "default/dashboards/123"),
            Target::Dashboard {
                id: "123".to_string(),
                write: true
            }
        );
        assert_eq!(
            c("POST", "default/dashboards/123/panels"),
            Target::Dashboard {
                id: "123".to_string(),
                write: true
            }
        );
        assert_eq!(
            c("GET", "default/dashboards/123/annotations"),
            Target::Dashboard {
                id: "123".to_string(),
                write: false
            }
        );
        assert_eq!(c("POST", "default/dashboards/123/public_links"), Target::Closed);
        assert_eq!(c("GET", "default/dashboards/123/public_links/1/status"), Target::Closed);
        assert_eq!(c("PATCH", "default/dashboards/move"), Target::Closed);
        assert_eq!(c("DELETE", "default/dashboards/bulk"), Target::Closed);
        assert_eq!(c("PUT", "default/folders/dashboards/123"), Target::Closed);
        assert_eq!(c("GET", "v2/default/folders/dashboards"), Target::FolderList);
        assert_eq!(
            c("GET", "api/v2/default/folders/dashboards/f1"),
            Target::Folder {
                id: "f1".to_string()
            }
        );
        assert_eq!(
            c("GET", "v2/default/folders/dashboards/name/Team"),
            Target::FolderByName {
                name: "Team".to_string()
            }
        );
        assert_eq!(c("POST", "v2/default/folders/dashboards"), Target::Closed);
        assert_eq!(c("GET", "v2/default/folders/alerts"), Target::Closed);
        assert_eq!(c("GET", "v2/default/alerts"), Target::Closed);
    }

    #[test]
    fn everything_else_is_closed_unless_listed() {
        assert_eq!(c("GET", "default/summary"), Target::Open);
        assert_eq!(c("GET", "default/users"), Target::Open);
        assert_eq!(c("POST", "default/users"), Target::Closed);
        assert_eq!(c("PUT", "default/users/me@cashify.in"), Target::OpenWrite);
        assert_eq!(c("PUT", "default/users/other@cashify.in"), Target::Closed);
        assert_eq!(c("POST", "default/savedviews"), Target::OpenWrite);
        assert_eq!(c("POST", "default/short"), Target::OpenWrite);
        assert_eq!(c("GET", "config"), Target::Open);
        assert_eq!(c("GET", "organizations"), Target::Open);
        for path in [
            "default/kv/oss_access_control",
            "default/kv",
            "default/pipelines",
            "default/alerts",
            "default/enrichment_tables/x",
            "default/passcode",
            "default/service_streams",
            "default/traces/service_graph/topology/current",
            "default/rum/x",
            "default/reports",
            "default/access_roles",
            "default/unknown_new_endpoint",
        ] {
            assert_eq!(c("GET", path), Target::Closed, "{path}");
        }
        assert_eq!(c("POST", "default/functions"), Target::Closed);
        assert_eq!(c("DELETE", "default/settings"), Target::Closed);
    }

    fn scope() -> Scope {
        let rule = |t: &str, name: &str, services: &[&str]| StreamRule {
            stream_type: t.to_string(),
            name: name.to_string(),
            services: services.iter().map(|s| s.to_string()).collect(),
        };
        Scope {
            streams: vec![
                rule("logs", "jarvis_el", &[]),
                rule("traces", "default", &["jarvis-el"]),
                rule("metrics", "*", &["jarvis-el"]),
            ],
            folders: vec![super::super::FolderRule {
                name: "Jarvis".to_string(),
                edit: true,
            }],
        }
    }

    fn with_ctx<T>(f: impl FnOnce(&Ctx) -> T) -> T {
        let scope = scope();
        f(&Ctx {
            scope: &scope,
            service_field: "service_name",
        })
    }

    fn body_sql(body: &[u8]) -> String {
        let json: Value = serde_json::from_slice(body).unwrap();
        json["query"]["sql"].as_str().unwrap().to_string()
    }

    #[test]
    fn search_body_is_checked_and_rewritten() {
        with_ctx(|ctx| {
            let ok = br#"{"query":{"sql":"SELECT * FROM jarvis_el","start_time":1,"end_time":2}}"#;
            assert_eq!(ctx.search_body(ok, "logs").unwrap(), None);

            let denied = br#"{"query":{"sql":"SELECT * FROM secret","start_time":1,"end_time":2}}"#;
            assert!(ctx.search_body(denied, "logs").is_err());

            let traces = br#"{"query":{"sql":"SELECT * FROM default","start_time":1,"end_time":2},"timeout":5}"#;
            let out = ctx.search_body(traces, "traces").unwrap().unwrap();
            assert_eq!(
                body_sql(&out),
                "SELECT * FROM default WHERE service_name IN ('jarvis-el')"
            );
            // the rest of the request is kept
            let json: Value = serde_json::from_slice(&out).unwrap();
            assert_eq!(json["timeout"], 5);
            assert_eq!(json["query"]["start_time"], 1);

            assert!(ctx.search_body(b"not json", "logs").is_err());
            assert!(ctx.search_body(br#"{"query":{}}"#, "logs").is_err());
        });
    }

    #[test]
    fn base64_queries_are_decoded_checked_and_encoded_again() {
        with_ctx(|ctx| {
            let body = serde_json::json!({
                "encoding": "base64",
                "query": {"sql": base64::encode("SELECT * FROM default"), "start_time": 1, "end_time": 2}
            });
            let out = ctx
                .search_body(&serde_json::to_vec(&body).unwrap(), "traces")
                .unwrap()
                .unwrap();
            assert_eq!(
                base64::decode_url(&body_sql(&out)).unwrap(),
                "SELECT * FROM default WHERE service_name IN ('jarvis-el')"
            );

            let body = serde_json::json!({
                "encoding": "base64",
                "query": {"sql": base64::encode("SELECT * FROM secret"), "start_time": 1, "end_time": 2}
            });
            assert!(
                ctx.search_body(&serde_json::to_vec(&body).unwrap(), "logs")
                    .is_err()
            );
        });
    }

    #[test]
    fn the_url_safe_base64_the_ui_sends_is_read() {
        with_ctx(|ctx| {
            // standard base64 of this ends in "=", which the UI sends as "."
            let sql = "SELECT * FROM \"default\"";
            let encoded = base64::encode_url(sql);
            assert!(encoded.ends_with('.'), "{encoded}");
            let body = serde_json::json!({
                "encoding": "base64",
                "query": {"sql": encoded, "start_time": 1, "end_time": 2}
            });
            let out = ctx
                .search_body(&serde_json::to_vec(&body).unwrap(), "traces")
                .unwrap()
                .unwrap();
            assert_eq!(
                base64::decode_url(&body_sql(&out)).unwrap(),
                "SELECT * FROM \"default\" WHERE service_name IN ('jarvis-el')"
            );

            let values = |sql: &str, stream: &str, stream_type: &str| {
                serde_json::to_vec(&serde_json::json!({
                    "fields": ["service_name"], "no_count": false,
                    "stream_name": stream, "stream_type": stream_type, "sql": sql
                }))
                .unwrap()
            };
            let out = ctx
                .values_stream_body(&values(&encoded, "default", "traces"))
                .unwrap()
                .unwrap();
            let json: Value = serde_json::from_slice(&out).unwrap();
            assert_eq!(
                base64::decode_url(json["sql"].as_str().unwrap()).unwrap(),
                "SELECT * FROM \"default\" WHERE service_name IN ('jarvis-el')"
            );
            // no query: the filtered one is supplied, encoded
            let out = ctx
                .values_stream_body(&values("", "default", "traces"))
                .unwrap()
                .unwrap();
            let json: Value = serde_json::from_slice(&out).unwrap();
            assert!(
                base64::decode_url(json["sql"].as_str().unwrap())
                    .unwrap()
                    .contains("service_name IN ('jarvis-el')")
            );
            // plain text is not what the handler reads: it would fall back to the whole stream
            assert!(ctx.values_stream_body(&values(sql, "default", "traces")).is_err());
            assert!(
                ctx.values_stream_body(&values(&base64::encode_url("SELECT * FROM secret"), "jarvis_el", "logs"))
                    .is_err()
            );
            assert!(ctx.values_stream_body(&values("", "secret", "logs")).is_err());
            assert_eq!(
                ctx.values_stream_body(&values("", "jarvis_el", "logs")).unwrap(),
                None
            );
        });
    }

    #[test]
    fn multi_search_checks_every_query() {
        with_ctx(|ctx| {
            let ok = br#"{"sql":["SELECT * FROM jarvis_el",{"sql":"SELECT 1 FROM jarvis_el"}],"start_time":1,"end_time":2}"#;
            assert_eq!(ctx.search_multi_body(ok, "logs").unwrap(), None);
            let bad = br#"{"sql":["SELECT * FROM jarvis_el",{"sql":"SELECT * FROM secret"}],"start_time":1,"end_time":2}"#;
            assert!(ctx.search_multi_body(bad, "logs").is_err());
            let filtered = br#"{"sql":[{"sql":"SELECT * FROM default"}],"start_time":1,"end_time":2}"#;
            let out = ctx.search_multi_body(filtered, "traces").unwrap().unwrap();
            let json: Value = serde_json::from_slice(&out).unwrap();
            assert_eq!(
                json["sql"][0]["sql"],
                "SELECT * FROM default WHERE service_name IN ('jarvis-el')"
            );
            assert!(ctx.search_multi_body(br#"{"sql":[]}"#, "logs").is_err());
        });
    }

    #[test]
    fn enrichment_lookups_in_functions_are_refused() {
        with_ctx(|ctx| {
            let body = br#"{"query":{"sql":"SELECT * FROM jarvis_el","query_fn":".x = get_enrichment_table_record!(\"t\", {})"}}"#;
            assert!(ctx.search_body(body, "logs").is_err());
            let body = br#"{"query":{"sql":"SELECT * FROM jarvis_el","query_fn":".x = 1"}}"#;
            assert!(ctx.search_body(body, "logs").is_ok());
        });
    }

    #[test]
    fn values_and_around_force_the_filter() {
        with_ctx(|ctx| {
            // full access, no query: nothing to change
            assert_eq!(ctx.stream_query("jarvis_el", "fields=level").unwrap(), None);
            assert!(ctx.stream_query("secret", "fields=level").is_err());
            // the type parameter picks the rule
            assert!(ctx.stream_query("jarvis_el", "type=traces").is_err());

            // filtered stream, no query: one is supplied
            let out = ctx
                .stream_query("default", "type=traces&fields=status")
                .unwrap()
                .unwrap();
            let pairs = parse_query(&out);
            assert_eq!(param(&pairs, "fields"), Some("status"));
            assert_eq!(
                base64::decode_url(param(&pairs, "sql").unwrap()).unwrap(),
                "SELECT * FROM \"default\" WHERE service_name IN ('jarvis-el')"
            );

            // a query that reaches for another stream
            let q = format!("sql={}", base64::encode_url("SELECT * FROM secret"));
            assert!(ctx.stream_query("jarvis_el", &q).is_err());
        });
    }

    #[test]
    fn trace_list_filter() {
        with_ctx(|ctx| {
            let out = ctx
                .trace_list("default", "filter=duration%20%3E%205&size=10")
                .unwrap()
                .unwrap();
            let pairs = parse_query(&out);
            assert_eq!(
                param(&pairs, "filter"),
                Some("(duration > 5) AND service_name IN ('jarvis-el')")
            );
            assert_eq!(param(&pairs, "size"), Some("10"));

            let out = ctx.trace_list("default", "size=10").unwrap().unwrap();
            assert_eq!(
                param(&parse_query(&out), "filter"),
                Some("service_name IN ('jarvis-el')")
            );
            assert!(ctx.trace_list("other", "size=10").is_err());
            assert!(ctx.trace_by_id("default").is_ok());
            assert!(ctx.trace_by_id("other").is_err());
        });
    }

    #[test]
    fn repeated_parameters_are_noticed() {
        assert_eq!(repeated_param(&parse_query("type=logs&type=traces")), Some("type"));
        assert_eq!(repeated_param(&parse_query("sql=a&x=1&sql=b")), Some("sql"));
        assert_eq!(repeated_param(&parse_query("type=logs&sql=a&match[]=a&match[]=b")), None);
    }

    #[test]
    fn prometheus_parameters() {
        with_ctx(|ctx| {
            let pairs = parse_query("query=up&start=1");
            let out = ctx.prom(&Prom::Query, &pairs, true).unwrap().unwrap();
            assert_eq!(param(&out, "query"), Some("up{service_name=\"jarvis-el\"}"));
            assert_eq!(param(&out, "start"), Some("1"));

            // no selector: one is added
            let out = ctx.prom(&Prom::Selector, &[], true).unwrap().unwrap();
            assert!(param(&out, "match[]").unwrap().contains("service_name=\"jarvis-el\""));
            // ... but not to the query string of a POST whose form carries it
            assert_eq!(ctx.prom(&Prom::Selector, &[], false).unwrap(), None);

            assert_eq!(ctx.prom(&Prom::Metadata, &[], true).unwrap(), None);
        });
    }

    #[test]
    fn list_responses_are_cut_down() {
        with_ctx(|ctx| {
            let body = br#"{"list":[{"name":"jarvis_el","stream_type":"logs"},{"name":"secret","stream_type":"logs"},{"name":"default","stream_type":"traces"},{"name":"jarvis_el","stream_type":"traces"}],"total":4}"#;
            let json: Value =
                serde_json::from_slice(&ctx.filter_stream_list(body).unwrap()).unwrap();
            assert_eq!(json["total"], 2);
            assert_eq!(json["list"][0]["name"], "jarvis_el");
            assert_eq!(json["list"][1]["stream_type"], "traces");

            let body = br#"{"list":[{"folderId":"1","name":"Jarvis"},{"folderId":"default","name":"default"}]}"#;
            let json: Value =
                serde_json::from_slice(&ctx.filter_folder_list(body).unwrap()).unwrap();
            assert_eq!(json["list"].as_array().unwrap().len(), 1);
            assert_eq!(json["list"][0]["name"], "Jarvis");
        });
    }
}
