//! Org-wide and per-application RBAC: roles, permissions, groups, permission-to-role
//! grants, group-to-role grants, and effective access resolution over `neotales-dbapi`.

use std::collections::BTreeSet;

use laravel::axum::http::StatusCode;
use laravel::container::Inject;
use laravel::http::{Request, Response};
use neotales_dbapi::{Dialect, Pool};
use serde::{Deserialize, Serialize};
use serde_json::json;
use vaelx_auth_core::{AuthStore as _, Id, MembershipStatus, Timestamp};
use vaelx_laravel_auth::{VaelAuth, VaelUserModel};
use vaelx_laravel_dbapi::DbapiManager;

use crate::ext_store::{
    bytes_param, decode_id_cell, exec, exec_insert_ignore, fetch_all, id_param, opt_text_param,
    text_param,
};
use crate::http_util::{
    created_json, fail, no_content, ok_json, parse_json_body, query_params, require_admin,
    require_user, user_is_admin,
};
use crate::state::VaelspireState;

/// Role record (org-wide when `app_id` is `None`, per-app when `Some`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppRole {
    /// `UUIDv7` role identifier.
    pub id: String,
    /// Optional OIDC `client_id` scoping this role to one application (`None` = org-wide).
    pub app_id: Option<String>,
    /// Role name (e.g. `"admin"`, `"vault-editor"`).
    pub name: String,
    /// Human-readable description.
    pub description: String,
}

/// Permission record (org-wide when `app_id` is `None`, per-app when `Some`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppPermission {
    /// `UUIDv7` permission identifier.
    pub id: String,
    /// Optional OIDC `client_id` scoping this permission to one application.
    pub app_id: Option<String>,
    /// Permission name (e.g. `"secrets:read"`).
    pub name: String,
    /// Human-readable description.
    pub description: String,
}

/// Group record in a tenant (shared with SCIM 2.0 `/scim/v2/Groups`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RbacGroup {
    /// `UUIDv7` group identifier.
    pub id: String,
    /// Group name.
    pub name: String,
    /// Optional external directory ID.
    pub external_id: Option<String>,
}

/// Effective resolved RBAC projection for one user (optionally scoped to one `app_id`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EffectiveAccess {
    /// Active group names the user belongs to.
    pub groups: Vec<String>,
    /// Union of direct user roles and group-inherited roles (`app:role` when app-scoped).
    pub roles: Vec<String>,
    /// Union of permissions granted to all effective roles.
    pub permissions: Vec<String>,
}

/// Resolves effective groups, direct + group-inherited roles, and permissions for `user_id`.
///
/// When `app_id` is `Some(id)`, includes org-wide (`app_id IS NULL`) plus roles matching `id`.
///
/// # Errors
/// Returns [`neotales_dbapi::DbError`] on query failure.
pub async fn resolve_effective_access(
    pool: &dyn Pool,
    tenant_id: Id,
    user_id: Id,
    app_id: Option<&str>,
) -> Result<EffectiveAccess, neotales_dbapi::DbError> {
    let tid = id_param(tenant_id)?;
    let uid = id_param(user_id)?;

    let group_rows = fetch_all(
        pool,
        "SELECT g.name FROM vs_group g \
         INNER JOIN vs_group_member gm ON gm.group_id = g.id \
         WHERE g.tenant_id = ? AND gm.user_id = ? ORDER BY g.name ASC",
        &[tid.clone(), uid.clone()],
    )
    .await?;

    let mut groups = BTreeSet::new();
    for row in group_rows {
        if let Ok(name) = row.read::<String>("name") {
            groups.insert(name);
        }
    }

    let role_rows = if let Some(app) = app_id {
        let app_p = text_param(app)?;
        fetch_all(
            pool,
            "SELECT DISTINCT r.id, r.app_id, r.name FROM vs_app_role r \
             WHERE r.tenant_id = ? AND (r.app_id IS NULL OR r.app_id = ?) AND ( \
               EXISTS (SELECT 1 FROM vs_user_role ur WHERE ur.tenant_id = r.tenant_id AND ur.user_id = ? AND ur.role_id = r.id) \
               OR EXISTS (SELECT 1 FROM vs_group_role gr INNER JOIN vs_group_member gm ON gm.group_id = gr.group_id INNER JOIN vs_group g ON g.id = gr.group_id WHERE g.tenant_id = r.tenant_id AND gr.role_id = r.id AND gm.user_id = ?) \
             )",
            &[tid.clone(), app_p, uid.clone(), uid],
        )
        .await?
    } else {
        fetch_all(
            pool,
            "SELECT DISTINCT r.id, r.app_id, r.name FROM vs_app_role r \
             WHERE r.tenant_id = ? AND ( \
               EXISTS (SELECT 1 FROM vs_user_role ur WHERE ur.tenant_id = r.tenant_id AND ur.user_id = ? AND ur.role_id = r.id) \
               OR EXISTS (SELECT 1 FROM vs_group_role gr INNER JOIN vs_group_member gm ON gm.group_id = gr.group_id INNER JOIN vs_group g ON g.id = gr.group_id WHERE g.tenant_id = r.tenant_id AND gr.role_id = r.id AND gm.user_id = ?) \
             )",
            &[tid.clone(), uid.clone(), uid],
        )
        .await?
    };

    let mut roles = BTreeSet::new();
    let mut role_ids = Vec::with_capacity(role_rows.len());
    for row in role_rows {
        let rid = decode_id_cell(&row, "id")?;
        let name: String = row.read("name")?;
        let scoped_app: Option<String> = row.read("app_id").ok();
        let label = match scoped_app {
            Some(ref app) if !app.is_empty() => format!("{app}:{name}"),
            _ => name,
        };
        roles.insert(label);
        role_ids.push(rid);
    }

    let mut permissions = BTreeSet::new();
    for chunk in role_ids.chunks(256) {
        let placeholders = vec!["?"; chunk.len()].join(", ");
        let sql = format!(
            "SELECT p.app_id, p.name FROM vs_app_permission p \
             INNER JOIN vs_app_role_permission rp ON rp.permission_id = p.id \
             WHERE p.tenant_id = ? AND rp.role_id IN ({placeholders})"
        );
        let mut params = Vec::with_capacity(1 + chunk.len());
        params.push(tid.clone());
        for rid in chunk {
            params.push(bytes_param(rid.as_bytes())?);
        }
        let perm_rows = fetch_all(pool, &sql, &params).await?;
        for prow in perm_rows {
            let pname: String = prow.read("name")?;
            let scoped_app: Option<String> = prow.read("app_id").ok();
            let label = match scoped_app {
                Some(ref app) if !app.is_empty() => format!("{app}:{pname}"),
                _ => pname,
            };
            permissions.insert(label);
        }
    }

    Ok(EffectiveAccess {
        groups: groups.into_iter().collect(),
        roles: roles.into_iter().collect(),
        permissions: permissions.into_iter().collect(),
    })
}

/// Checks quickly whether `user_id` holds org-wide `role_name` directly or via a tenant group.
///
/// # Errors
/// Returns [`neotales_dbapi::DbError`] on query failure.
pub async fn has_effective_role(
    pool: &dyn Pool,
    tenant_id: Id,
    user_id: Id,
    role_name: &str,
) -> Result<bool, neotales_dbapi::DbError> {
    let tid = id_param(tenant_id)?;
    let uid = id_param(user_id)?;
    let rname = text_param(role_name)?;
    let rows = fetch_all(
        pool,
        "SELECT r.id FROM vs_app_role r \
         WHERE r.tenant_id = ? AND r.app_id IS NULL AND r.name = ? AND ( \
           EXISTS (SELECT 1 FROM vs_user_role ur WHERE ur.tenant_id = r.tenant_id AND ur.user_id = ? AND ur.role_id = r.id) \
           OR EXISTS (SELECT 1 FROM vs_group_role gr INNER JOIN vs_group_member gm ON gm.group_id = gr.group_id INNER JOIN vs_group g ON g.id = gr.group_id WHERE g.tenant_id = r.tenant_id AND gr.role_id = r.id AND gm.user_id = ?) \
         ) LIMIT 1",
        &[tid, rname, uid.clone(), uid],
    )
    .await?;
    Ok(!rows.is_empty())
}

async fn entity_in_tenant(
    pool: &dyn Pool,
    table: &str,
    tenant_id: Id,
    id: Id,
) -> Result<bool, neotales_dbapi::DbError> {
    let sql = format!("SELECT id FROM {table} WHERE tenant_id = ? AND id = ? LIMIT 1");
    let rows = fetch_all(pool, &sql, &[id_param(tenant_id)?, id_param(id)?]).await?;
    Ok(!rows.is_empty())
}

async fn user_in_tenant(
    pool: &dyn Pool,
    tenant_id: Id,
    user_id: Id,
) -> Result<bool, neotales_dbapi::DbError> {
    Ok(VaelUserModel::find_by_id(pool, user_id)
        .await?
        .is_some_and(|u| u.tenant_id == tenant_id))
}

fn paged_limit_offset(request: &Request) -> (u64, u64) {
    let qp = query_params(request);
    let limit = qp
        .get("limit")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(100)
        .clamp(1, 500);
    let offset = qp
        .get("offset")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
        .min(100_000);
    (limit, offset)
}

fn apply_paging_clause(
    dialect: Option<Dialect>,
    base_sql: &str,
    limit: u64,
    offset: u64,
) -> String {
    match dialect {
        Some(Dialect::Mssql) => {
            format!("{base_sql} OFFSET {offset} ROWS FETCH NEXT {limit} ROWS ONLY")
        }
        _ => format!("{base_sql} LIMIT {limit} OFFSET {offset}"),
    }
}

/// Idempotently creates the `admin` role in `auth`'s tenant if absent and assigns it to `email`.
///
/// # Errors
/// Returns an error string if the user, membership, or role store operations fail.
pub async fn grant_admin_role_by_email(auth: &VaelAuth, email: &str) -> Result<Id, String> {
    let now = Timestamp::now_utc();
    let user = auth
        .store()
        .find_user(auth.tenant_id(), email)
        .await
        .map_err(|e| format!("failed to look up user {email}: {e:?}"))?;
    let role_id = match auth.store().list_roles(auth.tenant_id()).await {
        Ok(roles) => {
            if let Some(existing) = roles.iter().find(|r| r.name == "admin") {
                existing.id
            } else {
                auth.engine()
                    .create_role(auth.tenant_id(), "admin")
                    .await
                    .map_err(|e| format!("failed to create admin role: {e:?}"))?
            }
        }
        Err(e) => return Err(format!("failed to list roles: {e:?}")),
    };
    let membership = match auth
        .store()
        .find_membership(auth.tenant_id(), user.id)
        .await
    {
        Ok(m) => m,
        Err(_) => auth
            .engine()
            .call()
            .create_membership(auth.tenant_id(), user.id, MembershipStatus::Active, now)
            .await
            .map_err(|e| format!("failed to create admin membership: {e:?}"))?,
    };
    auth.engine()
        .assign_role(membership.id, role_id, now)
        .await
        .map_err(|e| format!("failed to assign admin role: {e:?}"))?;
    Ok(user.id)
}

#[derive(Deserialize)]
struct CreateNamedScopeBody {
    #[serde(default)]
    app_id: Option<String>,
    name: String,
    #[serde(default)]
    description: String,
}

#[derive(Deserialize)]
struct CreateGroupBody {
    name: String,
    #[serde(default)]
    external_id: Option<String>,
}

pub(crate) async fn list_roles(
    _state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (auth, _) = match require_admin(&auth, Some(&*pool), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Ok(tid) = id_param(auth.tenant_id()) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    let (limit, offset) = paged_limit_offset(&request);
    let sql = apply_paging_clause(
        pool.dialect(),
        "SELECT id, app_id, name, description FROM vs_app_role WHERE tenant_id = ? ORDER BY name ASC",
        limit,
        offset,
    );
    let Ok(rows) = fetch_all(&*pool, &sql, &[tid]).await else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "query failed");
    };
    let roles = rows_to_roles(&rows);
    ok_json(json!({ "roles": roles }))
}

pub(crate) async fn create_role(
    _state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (auth, _) = match require_admin(&auth, Some(&*pool), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let body: CreateNamedScopeBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let name = body.name.trim();
    if name.is_empty() || name.len() > 128 {
        return fail(StatusCode::BAD_REQUEST, "invalid role name");
    }
    let app_id = body
        .app_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let id = Id::now_v7();
    let now = Timestamp::now_utc().to_string();
    let Ok(params) = (|| -> Result<_, neotales_dbapi::DbError> {
        Ok([
            id_param(id)?,
            id_param(auth.tenant_id())?,
            opt_text_param(app_id.as_deref())?,
            text_param(name)?,
            text_param(body.description.trim())?,
            text_param(&now)?,
        ])
    })() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    if exec(
        &*pool,
        "INSERT INTO vs_app_role (id, tenant_id, app_id, name, description, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        &params,
    )
    .await
    .is_err()
    {
        return fail(StatusCode::CONFLICT, "role already exists");
    }
    created_json(json!(AppRole {
        id: id.to_string(),
        app_id,
        name: name.to_owned(),
        description: body.description.trim().to_owned(),
    }))
}

pub(crate) async fn list_permissions(
    _state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (auth, _) = match require_admin(&auth, Some(&*pool), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Ok(tid) = id_param(auth.tenant_id()) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    let (limit, offset) = paged_limit_offset(&request);
    let sql = apply_paging_clause(
        pool.dialect(),
        "SELECT id, app_id, name, description FROM vs_app_permission WHERE tenant_id = ? ORDER BY name ASC",
        limit,
        offset,
    );
    let Ok(rows) = fetch_all(&*pool, &sql, &[tid]).await else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "query failed");
    };
    let permissions = rows_to_permissions(&rows);
    ok_json(json!({ "permissions": permissions }))
}

pub(crate) async fn create_permission(
    _state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (auth, _) = match require_admin(&auth, Some(&*pool), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let body: CreateNamedScopeBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let name = body.name.trim();
    if name.is_empty() || name.len() > 128 {
        return fail(StatusCode::BAD_REQUEST, "invalid permission name");
    }
    let app_id = body
        .app_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let id = Id::now_v7();
    let now = Timestamp::now_utc().to_string();
    let Ok(params) = (|| -> Result<_, neotales_dbapi::DbError> {
        Ok([
            id_param(id)?,
            id_param(auth.tenant_id())?,
            opt_text_param(app_id.as_deref())?,
            text_param(name)?,
            text_param(body.description.trim())?,
            text_param(&now)?,
        ])
    })() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    if exec(
        &*pool,
        "INSERT INTO vs_app_permission (id, tenant_id, app_id, name, description, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        &params,
    )
    .await
    .is_err()
    {
        return fail(StatusCode::CONFLICT, "permission already exists");
    }
    created_json(json!(AppPermission {
        id: id.to_string(),
        app_id,
        name: name.to_owned(),
        description: body.description.trim().to_owned(),
    }))
}

pub(crate) async fn grant_permission_to_role(
    _state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (auth, _) = match require_admin(&auth, Some(&*pool), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let (Some(raw_role), Some(raw_perm)) = (request.route("role_id"), request.route("perm_id"))
    else {
        return fail(StatusCode::BAD_REQUEST, "missing route params");
    };
    let (Ok(rid), Ok(pid)) = (Id::parse_str(raw_role), Id::parse_str(raw_perm)) else {
        return fail(StatusCode::BAD_REQUEST, "invalid identifier");
    };
    if !entity_in_tenant(&*pool, "vs_app_role", auth.tenant_id(), rid)
        .await
        .unwrap_or(false)
        || !entity_in_tenant(&*pool, "vs_app_permission", auth.tenant_id(), pid)
            .await
            .unwrap_or(false)
    {
        return fail(StatusCode::NOT_FOUND, "role or permission not found");
    }
    let (Ok(rp), Ok(pp)) = (id_param(rid), id_param(pid)) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    if exec_insert_ignore(
        &*pool,
        "vs_app_role_permission",
        &["role_id", "permission_id"],
        &["role_id", "permission_id"],
        &[rp, pp],
    )
    .await
    .is_err()
    {
        return fail(
            StatusCode::BAD_REQUEST,
            "failed to link role and permission",
        );
    }
    no_content()
}

pub(crate) async fn revoke_permission_from_role(
    _state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (auth, _) = match require_admin(&auth, Some(&*pool), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let (Some(raw_role), Some(raw_perm)) = (request.route("role_id"), request.route("perm_id"))
    else {
        return fail(StatusCode::BAD_REQUEST, "missing route params");
    };
    let (Ok(rid), Ok(pid)) = (Id::parse_str(raw_role), Id::parse_str(raw_perm)) else {
        return fail(StatusCode::BAD_REQUEST, "invalid identifier");
    };
    if !entity_in_tenant(&*pool, "vs_app_role", auth.tenant_id(), rid)
        .await
        .unwrap_or(false)
        || !entity_in_tenant(&*pool, "vs_app_permission", auth.tenant_id(), pid)
            .await
            .unwrap_or(false)
    {
        return fail(StatusCode::NOT_FOUND, "role or permission not found");
    }
    let (Ok(rp), Ok(pp)) = (id_param(rid), id_param(pid)) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    let _ = exec(
        &*pool,
        "DELETE FROM vs_app_role_permission WHERE role_id = ? AND permission_id = ?",
        &[rp, pp],
    )
    .await;
    no_content()
}

pub(crate) async fn list_groups(
    _state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (auth, _) = match require_admin(&auth, Some(&*pool), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Ok(tid) = id_param(auth.tenant_id()) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    let (limit, offset) = paged_limit_offset(&request);
    let sql = apply_paging_clause(
        pool.dialect(),
        "SELECT id, name, external_id FROM vs_group WHERE tenant_id = ? ORDER BY name ASC",
        limit,
        offset,
    );
    let Ok(rows) = fetch_all(&*pool, &sql, &[tid]).await else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "query failed");
    };
    let groups: Vec<RbacGroup> = rows
        .iter()
        .filter_map(|r| {
            let gid = decode_id_cell(r, "id").ok()?;
            Some(RbacGroup {
                id: gid.to_string(),
                name: r.read("name").unwrap_or_default(),
                external_id: r
                    .read::<String>("external_id")
                    .ok()
                    .filter(|s| !s.is_empty()),
            })
        })
        .collect();
    ok_json(json!({ "groups": groups }))
}

pub(crate) async fn create_group(
    _state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (auth, _) = match require_admin(&auth, Some(&*pool), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let body: CreateGroupBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let name = body.name.trim();
    if name.is_empty() || name.len() > 128 {
        return fail(StatusCode::BAD_REQUEST, "invalid group name");
    }
    let id = Id::now_v7();
    let now = Timestamp::now_utc().to_string();
    let ext = body
        .external_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let Ok(params) = (|| -> Result<_, neotales_dbapi::DbError> {
        Ok([
            id_param(id)?,
            id_param(auth.tenant_id())?,
            text_param(name)?,
            opt_text_param(ext.as_deref())?,
            text_param(&now)?,
        ])
    })() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    if exec(
        &*pool,
        "INSERT INTO vs_group (id, tenant_id, name, external_id, created_at) VALUES (?, ?, ?, ?, ?)",
        &params,
    )
    .await
    .is_err()
    {
        return fail(StatusCode::CONFLICT, "group already exists");
    }
    created_json(json!(RbacGroup {
        id: id.to_string(),
        name: name.to_owned(),
        external_id: ext,
    }))
}

pub(crate) async fn add_group_member(
    _state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (auth, _) = match require_admin(&auth, Some(&*pool), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let (Some(raw_group), Some(raw_user)) = (request.route("group_id"), request.route("user_id"))
    else {
        return fail(StatusCode::BAD_REQUEST, "missing route params");
    };
    let (Ok(gid), Ok(uid)) = (Id::parse_str(raw_group), Id::parse_str(raw_user)) else {
        return fail(StatusCode::BAD_REQUEST, "invalid identifier");
    };
    if !entity_in_tenant(&*pool, "vs_group", auth.tenant_id(), gid)
        .await
        .unwrap_or(false)
        || !user_in_tenant(&*pool, auth.tenant_id(), uid)
            .await
            .unwrap_or(false)
    {
        return fail(StatusCode::NOT_FOUND, "group or user not found");
    }
    let (Ok(gp), Ok(up)) = (id_param(gid), id_param(uid)) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    if exec_insert_ignore(
        &*pool,
        "vs_group_member",
        &["group_id", "user_id"],
        &["group_id", "user_id"],
        &[gp, up],
    )
    .await
    .is_err()
    {
        return fail(StatusCode::BAD_REQUEST, "failed to add user to group");
    }
    no_content()
}

pub(crate) async fn remove_group_member(
    _state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (auth, _) = match require_admin(&auth, Some(&*pool), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let (Some(raw_group), Some(raw_user)) = (request.route("group_id"), request.route("user_id"))
    else {
        return fail(StatusCode::BAD_REQUEST, "missing route params");
    };
    let (Ok(gid), Ok(uid)) = (Id::parse_str(raw_group), Id::parse_str(raw_user)) else {
        return fail(StatusCode::BAD_REQUEST, "invalid identifier");
    };
    if !entity_in_tenant(&*pool, "vs_group", auth.tenant_id(), gid)
        .await
        .unwrap_or(false)
    {
        return fail(StatusCode::NOT_FOUND, "group not found");
    }
    let (Ok(gp), Ok(up)) = (id_param(gid), id_param(uid)) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    let _ = exec(
        &*pool,
        "DELETE FROM vs_group_member WHERE group_id = ? AND user_id = ?",
        &[gp, up],
    )
    .await;
    no_content()
}

pub(crate) async fn assign_role_to_group(
    _state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (auth, _) = match require_admin(&auth, Some(&*pool), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let (Some(raw_group), Some(raw_role)) = (request.route("group_id"), request.route("role_id"))
    else {
        return fail(StatusCode::BAD_REQUEST, "missing route params");
    };
    let (Ok(gid), Ok(rid)) = (Id::parse_str(raw_group), Id::parse_str(raw_role)) else {
        return fail(StatusCode::BAD_REQUEST, "invalid identifier");
    };
    if !entity_in_tenant(&*pool, "vs_group", auth.tenant_id(), gid)
        .await
        .unwrap_or(false)
        || !entity_in_tenant(&*pool, "vs_app_role", auth.tenant_id(), rid)
            .await
            .unwrap_or(false)
    {
        return fail(StatusCode::NOT_FOUND, "group or role not found");
    }
    let (Ok(gp), Ok(rp)) = (id_param(gid), id_param(rid)) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    if exec_insert_ignore(
        &*pool,
        "vs_group_role",
        &["group_id", "role_id"],
        &["group_id", "role_id"],
        &[gp, rp],
    )
    .await
    .is_err()
    {
        return fail(StatusCode::BAD_REQUEST, "failed to assign role to group");
    }
    no_content()
}

pub(crate) async fn assign_role_to_user(
    _state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (auth, _) = match require_admin(&auth, Some(&*pool), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let (Some(raw_user), Some(raw_role)) = (request.route("user_id"), request.route("role_id"))
    else {
        return fail(StatusCode::BAD_REQUEST, "missing route params");
    };
    let (Ok(uid), Ok(rid)) = (Id::parse_str(raw_user), Id::parse_str(raw_role)) else {
        return fail(StatusCode::BAD_REQUEST, "invalid identifier");
    };
    if !user_in_tenant(&*pool, auth.tenant_id(), uid)
        .await
        .unwrap_or(false)
        || !entity_in_tenant(&*pool, "vs_app_role", auth.tenant_id(), rid)
            .await
            .unwrap_or(false)
    {
        return fail(StatusCode::NOT_FOUND, "user or role not found");
    }
    let (Ok(tid), Ok(up), Ok(rp)) = (id_param(auth.tenant_id()), id_param(uid), id_param(rid))
    else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    if exec_insert_ignore(
        &*pool,
        "vs_user_role",
        &["tenant_id", "user_id", "role_id"],
        &["tenant_id", "user_id", "role_id"],
        &[tid, up, rp],
    )
    .await
    .is_err()
    {
        return fail(StatusCode::BAD_REQUEST, "failed to assign role to user");
    }
    no_content()
}

pub(crate) async fn get_effective_access(
    _state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let (auth, caller) = match require_user(&auth, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(raw_user) = request.route("user_id") else {
        return fail(StatusCode::BAD_REQUEST, "missing user_id");
    };
    let Ok(uid) = Id::parse_str(raw_user) else {
        return fail(StatusCode::BAD_REQUEST, "invalid user identifier");
    };
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    if caller.id != uid {
        if !user_is_admin(&auth, Some(&*pool), &caller).await {
            return fail(
                StatusCode::FORBIDDEN,
                "forbidden: admin role required to inspect another user",
            );
        }
        if !user_in_tenant(&*pool, auth.tenant_id(), uid)
            .await
            .unwrap_or(false)
        {
            return fail(StatusCode::NOT_FOUND, "user not found");
        }
    }
    let app_id = query_params(&request)
        .get("app_id")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    match resolve_effective_access(&*pool, auth.tenant_id(), uid, app_id.as_deref()).await {
        Ok(access) => ok_json(json!(access)),
        Err(_) => fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to resolve access",
        ),
    }
}

fn rows_to_roles(rows: &[neotales_dbapi::Row]) -> Vec<AppRole> {
    rows.iter()
        .filter_map(|r| {
            let id = decode_id_cell(r, "id").ok()?.to_string();
            Some(AppRole {
                id,
                app_id: r.read::<String>("app_id").ok().filter(|s| !s.is_empty()),
                name: r.read("name").unwrap_or_default(),
                description: r.read("description").unwrap_or_default(),
            })
        })
        .collect()
}

fn rows_to_permissions(rows: &[neotales_dbapi::Row]) -> Vec<AppPermission> {
    rows.iter()
        .filter_map(|r| {
            let id = decode_id_cell(r, "id").ok()?.to_string();
            Some(AppPermission {
                id,
                app_id: r.read::<String>("app_id").ok().filter(|s| !s.is_empty()),
                name: r.read("name").unwrap_or_default(),
                description: r.read("description").unwrap_or_default(),
            })
        })
        .collect()
}
