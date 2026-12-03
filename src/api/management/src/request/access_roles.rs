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

//! Manage access roles in the OSS build (Cashify fork): which streams, services and dashboard
//! folders each non-admin user may see. Admins only (`auth::oss_rbac`). The whole document of
//! an organization is read and written at once; see `openobserve_core::oss_access`.

use axum::{
    Json,
    extract::Path,
    response::{IntoResponse, Response},
};

use crate::{
    common::meta::http::HttpResponse as MetaHttpResponse,
    service::oss_access::{self, AccessDoc},
};

/// `GET /{org_id}/access_roles`
pub async fn get(Path(org_id): Path<String>) -> Response {
    Json(oss_access::load(&org_id).await.as_ref().clone()).into_response()
}

/// `PUT /{org_id}/access_roles`: replace the roles and who holds them.
pub async fn put(Path(org_id): Path<String>, Json(mut doc): Json<AccessDoc>) -> Response {
    // Emails are matched in lower case; a user left without roles is simply not listed.
    doc.users = std::mem::take(&mut doc.users)
        .into_iter()
        .filter(|(_, roles)| !roles.is_empty())
        .map(|(email, roles)| (email.trim().to_lowercase(), roles))
        .collect();
    match oss_access::save(&org_id, &doc).await {
        Ok(()) => Json(doc).into_response(),
        Err(e) => MetaHttpResponse::bad_request(e),
    }
}
