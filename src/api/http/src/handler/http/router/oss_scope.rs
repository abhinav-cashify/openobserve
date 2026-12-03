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

//! Applies access roles to API requests in the OSS build (Cashify fork).
//!
//! Runs after authentication. A user without a restriction passes straight through. For a
//! restricted user the request is classified (`oss_access::request::classify`); then it is
//! refused, passed on, passed on with its query changed so it only reads what the user may
//! read, or its list response is cut down. See `openobserve_core::oss_access`.

use axum::{
    body::{Body, Bytes, to_bytes},
    extract::Request,
    http::{HeaderValue, Method, StatusCode, Uri, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use common::meta::http::{ERROR_HEADER, HttpResponse as MetaHttpResponse};
use config::meta::folder::FolderType;
use openobserve_core::{
    auth::{org_from_path, routed_path},
    oss_access::{
        self, FolderAccess, Scope,
        request::{
            Ctx, Prom, Target, build_query, classify, param, parse_query, repeated_param,
            stream_type_param,
        },
    },
};

/// Largest request body read to check a query, and largest list response filtered.
const MAX_REQUEST_BODY: usize = 4 * 1024 * 1024;
const MAX_LIST_RESPONSE: usize = 256 * 1024 * 1024;

struct Caller {
    email: String,
    method: String,
    path: String,
}

impl Caller {
    fn refuse(&self, reason: impl AsRef<str>) -> Response {
        let reason = reason.as_ref();
        log::info!(
            "[oss-access] refused {} {} for {}: {reason}",
            self.method,
            self.path,
            self.email
        );
        let mut response = MetaHttpResponse::forbidden(format!("Unauthorized Access: {reason}"));
        // Picked up, and removed again, by the audit trail.
        if let Ok(value) = HeaderValue::from_str(&format!("access role: {reason}")) {
            response.headers_mut().insert(ERROR_HEADER, value);
        }
        response
    }

    fn failed(&self, what: &str, error: impl std::fmt::Display) -> Response {
        log::error!(
            "[oss-access] {what} for {} {} ({}): {error}",
            self.method,
            self.path,
            self.email
        );
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not check your access role for this request",
        )
            .into_response()
    }
}

fn with_query(mut request: Request, query: &str) -> Result<Request, String> {
    let path = request.uri().path();
    let path_and_query = if query.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{query}")
    };
    let mut parts = request.uri().clone().into_parts();
    parts.path_and_query = Some(path_and_query.parse().map_err(|_| "bad query string")?);
    *request.uri_mut() = Uri::from_parts(parts).map_err(|_| "bad query string")?;
    Ok(request)
}

fn with_body(mut parts: axum::http::request::Parts, body: Bytes) -> Request {
    parts.headers.remove(header::TRANSFER_ENCODING);
    parts
        .headers
        .insert(header::CONTENT_LENGTH, HeaderValue::from(body.len()));
    Request::from_parts(parts, Body::from(body))
}

/// Run the handler, then replace a successful JSON list with its filtered form.
async fn filtered(
    caller: &Caller,
    request: Request,
    next: Next,
    filter: impl FnOnce(&[u8]) -> Result<Vec<u8>, String>,
) -> Response {
    let response = next.run(request).await;
    if !response.status().is_success() {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    let bytes = match to_bytes(body, MAX_LIST_RESPONSE).await {
        Ok(bytes) => bytes,
        Err(e) => return caller.failed("reading the list", e),
    };
    // A list that cannot be filtered is not shown at all.
    match filter(&bytes) {
        Ok(filtered) => {
            parts.headers.remove(header::TRANSFER_ENCODING);
            parts
                .headers
                .insert(header::CONTENT_LENGTH, HeaderValue::from(filtered.len()));
            Response::from_parts(parts, Body::from(filtered))
        }
        Err(e) => caller.failed("filtering the list", e),
    }
}

/// The dashboard folder with this id, by name, as the scope sees it.
async fn folder_access(
    caller: &Caller,
    scope: &Scope,
    org_id: &str,
    folder_id: &str,
) -> Result<Option<FolderAccess>, Response> {
    match infra::table::folders::get(org_id, folder_id, FolderType::Dashboards).await {
        Ok(Some(folder)) => Ok(Some(scope.folder(&folder.name))),
        Ok(None) => Ok(None),
        Err(e) => Err(caller.failed("looking up the folder", e)),
    }
}

pub async fn scope_middleware(request: Request, next: Next) -> Response {
    let email = request
        .headers()
        .get("user_id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    if email.is_empty() {
        return next.run(request).await;
    }
    let path = routed_path(request.uri().path()).to_string();
    let org_id = org_from_path(&path.split('/').collect::<Vec<&str>>()).to_string();
    // Routes that name no org resolve no user here and carry no stream data.
    let Some(user) = openobserve_core::users::get_user(Some(&org_id), &email).await else {
        return next.run(request).await;
    };
    let Some(scope) = oss_access::scope_for_user(&org_id, &email, &user.role).await else {
        return next.run(request).await;
    };

    let mut caller = Caller {
        email,
        method: request.method().to_string(),
        path,
    };
    let query = request.uri().query().unwrap_or("").to_string();

    // The handlers see path segments decoded, so the check must as well.
    let mut decoded = Vec::new();
    for segment in caller.path.split('/') {
        match urlencoding::decode(segment) {
            Ok(text) if !text.contains('/') => decoded.push(text.into_owned()),
            _ => return caller.refuse("the request path could not be read"),
        }
    }
    caller.path = decoded.join("/");
    if let Some(name) = repeated_param(&parse_query(&query)) {
        return caller.refuse(format!("the parameter '{name}' is given more than once"));
    }
    let service_field = oss_access::service_field();
    let ctx = Ctx {
        scope: &scope,
        service_field: &service_field,
    };

    match classify(&caller.method, &caller.path, &caller.email) {
        Target::Closed => caller.refuse("this is not available with your access role"),
        Target::Open | Target::OpenWrite | Target::DashboardList => next.run(request).await,

        target @ (Target::Search | Target::SearchMulti | Target::ValuesStream) => {
            let default_type = stream_type_param(&parse_query(&query));
            let (parts, body) = request.into_parts();
            let bytes = match to_bytes(body, MAX_REQUEST_BODY).await {
                Ok(bytes) => bytes,
                Err(_) => return caller.refuse("the query is too large to check"),
            };
            let checked = match target {
                Target::Search => ctx.search_body(&bytes, &default_type),
                Target::SearchMulti => ctx.search_multi_body(&bytes, &default_type),
                _ => ctx.values_stream_body(&bytes),
            };
            match checked {
                Err(reason) => caller.refuse(reason),
                Ok(None) => next.run(with_body(parts, bytes)).await,
                Ok(Some(changed)) => next.run(with_body(parts, Bytes::from(changed))).await,
            }
        }

        Target::StreamQuery { stream } => match ctx.stream_query(&stream, &query) {
            Err(reason) => caller.refuse(reason),
            Ok(None) => next.run(request).await,
            Ok(Some(changed)) => match with_query(request, &changed) {
                Ok(request) => next.run(request).await,
                Err(e) => caller.failed("rewriting the query", e),
            },
        },
        Target::TraceList { stream } => match ctx.trace_list(&stream, &query) {
            Err(reason) => caller.refuse(reason),
            Ok(None) => next.run(request).await,
            Ok(Some(changed)) => match with_query(request, &changed) {
                Ok(request) => next.run(request).await,
                Err(e) => caller.failed("rewriting the query", e),
            },
        },
        Target::AroundMulti { streams } => match ctx.around_multi(&streams, &query) {
            Err(reason) => caller.refuse(reason),
            Ok(()) => next.run(request).await,
        },
        Target::TraceById { stream } => match ctx.trace_by_id(&stream) {
            Err(reason) => caller.refuse(reason),
            Ok(()) => next.run(request).await,
        },
        Target::Schema { stream } => match ctx.schema(&stream, &query) {
            Err(reason) => caller.refuse(reason),
            Ok(()) => next.run(request).await,
        },

        Target::Prom(kind) => prometheus(&caller, &ctx, &kind, &query, request, next).await,

        Target::StreamList => {
            filtered(&caller, request, next, |body| ctx.filter_stream_list(body)).await
        }
        Target::FolderList => {
            filtered(&caller, request, next, |body| ctx.filter_folder_list(body)).await
        }
        Target::FolderByName { name } => {
            if scope.folder(&name) == FolderAccess::None {
                return caller.refuse(format!("you do not have access to the folder '{name}'"));
            }
            next.run(request).await
        }
        Target::Folder { id } => match folder_access(&caller, &scope, &org_id, &id).await {
            Err(response) => response,
            Ok(Some(FolderAccess::None)) => {
                caller.refuse("you do not have access to this dashboard folder")
            }
            // an unknown folder is the handler's 404
            Ok(_) => next.run(request).await,
        },
        Target::DashboardCreate => {
            let pairs = parse_query(&query);
            let folder_id = param(&pairs, "folder")
                .filter(|f| !f.is_empty())
                .unwrap_or(config::meta::folder::DEFAULT_FOLDER);
            match folder_access(&caller, &scope, &org_id, folder_id).await {
                Err(response) => response,
                Ok(Some(FolderAccess::Edit)) => next.run(request).await,
                Ok(_) => caller.refuse("you may not create dashboards in this folder"),
            }
        }
        Target::Dashboard { id, write } => {
            match infra::table::dashboards::get_by_id(&org_id, &id).await {
                Err(e) => caller.failed("looking up the dashboard", e),
                // an unknown dashboard is the handler's 404
                Ok(None) => next.run(request).await,
                Ok(Some((folder, _))) => match (scope.folder(&folder.name), write) {
                    (FolderAccess::Edit, _) | (FolderAccess::View, false) => {
                        next.run(request).await
                    }
                    (FolderAccess::View, true) => {
                        caller.refuse("you may only view dashboards in this folder")
                    }
                    (FolderAccess::None, _) => {
                        caller.refuse("you do not have access to this dashboard")
                    }
                },
            }
        }
    }
}

/// PromQL endpoints take their parameters from the query string and, for a POST, from a form
/// body whose fields win. Both are checked, so whichever the handler reads is safe.
async fn prometheus(
    caller: &Caller,
    ctx: &Ctx<'_>,
    kind: &Prom,
    query: &str,
    request: Request,
    next: Next,
) -> Response {
    let is_post = request.method() == Method::POST;
    let request = match ctx.prom(kind, &parse_query(query), true) {
        Err(reason) => return caller.refuse(reason),
        Ok(None) => request,
        Ok(Some(changed)) => match with_query(request, &build_query(&changed)) {
            Ok(request) => request,
            Err(e) => return caller.failed("rewriting the query", e),
        },
    };
    if !is_post {
        return next.run(request).await;
    }
    let (parts, body) = request.into_parts();
    let bytes = match to_bytes(body, MAX_REQUEST_BODY).await {
        Ok(bytes) => bytes,
        Err(_) => return caller.refuse("the query is too large to check"),
    };
    let Ok(form) = std::str::from_utf8(&bytes) else {
        return caller.refuse("the request body is not a form");
    };
    match ctx.prom(kind, &parse_query(form), true) {
        Err(reason) => caller.refuse(reason),
        Ok(None) => next.run(with_body(parts, bytes)).await,
        Ok(Some(changed)) => {
            next.run(with_body(parts, Bytes::from(build_query(&changed))))
                .await
        }
    }
}
