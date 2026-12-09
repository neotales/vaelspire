//! SCIM 2.0 (RFC 7643 / RFC 7644) directory provisioning endpoints:
//! `/scim/v2/ServiceProviderConfig`, `/scim/v2/Users`, and `/scim/v2/Groups`.
//! Accepts per-org SCIM bearer tokens (`vs_scim_*`), active admin sessions, or API keys.

use std::collections::{BTreeMap, HashSet};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::axum::http::{HeaderValue, StatusCode, header};
use laravel::axum::response::IntoResponse as _;
use laravel::container::Inject;
use laravel::http::{Request, Response};
use neotales_dbapi::{Dialect, Parameter, Pool, QueryOptions, TxOptions};
use serde::Deserialize;
use serde_json::{Value, json};
use vaelx_auth::hash_password;
use vaelx_auth_core::privacy::format_email_for_log;
use vaelx_auth_core::{Id, Timestamp};
use vaelx_laravel_auth::{VaelAuth, VaelUserModel};
use vaelx_laravel_dbapi::DbapiManager;

use crate::ext_store::{
    decode_id_cell, dialect_sql, exec, fetch_all, fetch_one, id_param, opt_text_param,
    render_insert_ignore, text_param,
};
use crate::gdpr::erase_user_gdpr;
use crate::http_util::{
    extract_bearer_token, no_content, parse_json_body, query_params, require_admin_or_scope,
    resolve_request_auth,
};
use crate::org::{
    load_org_policy, load_verified_domains, validate_email_against_policy, verify_scim_token,
};
use crate::state::VaelspireState;

const SCIM_CONTENT_TYPE: &str = "application/scim+json; charset=utf-8";
const SCIM_USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const SCIM_GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const SCIM_LIST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";

fn scim_json(status: StatusCode, value: impl serde::Serialize) -> Response {
    let body = serde_json::to_string(&value).unwrap_or_else(|_| "{}".to_owned());
    let content_type = HeaderValue::from_static(SCIM_CONTENT_TYPE);
    Response::from_http((status, [(header::CONTENT_TYPE, content_type)], body).into_response())
}

fn scim_error(status: StatusCode, detail: &str) -> Response {
    scim_json(
        status,
        json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
            "status": status.as_u16().to_string(),
            "detail": detail,
        }),
    )
}

async fn authorize_scim(
    pool: &dyn Pool,
    auth: &VaelAuth,
    request: &Request,
) -> Result<VaelAuth, Response> {
    let scoped = resolve_request_auth(auth, request).await?;
    if let Some(bearer) = extract_bearer_token(request.headers())
        && verify_scim_token(pool, scoped.digest_key(), scoped.tenant_id(), bearer).await
    {
        return Ok(scoped);
    }
    require_admin_or_scope(&scoped, Some(pool), request, &["scim", "scim:write"])
        .await
        .map(|(a, _)| a)
        .map_err(|err_resp| {
            let status = err_resp.status();
            let detail = if status == StatusCode::FORBIDDEN {
                "forbidden: admin role or scim scope required"
            } else {
                "authentication required"
            };
            scim_error(status, detail)
        })
}

fn user_to_scim(user: &VaelUserModel) -> Value {
    json!({
        "schemas": [SCIM_USER_SCHEMA],
        "id": user.id.to_string(),
        "userName": user.email,
        "active": user.status == "active",
        "emails": [{ "value": user.email, "primary": true }],
        "meta": {
            "resourceType": "User",
            "created": user.created_at,
        }
    })
}

fn group_to_scim(id: Id, name: &str, external_id: Option<&str>, members: &[Id]) -> Value {
    let member_objs: Vec<Value> = members
        .iter()
        .map(|uid| json!({ "value": uid.to_string() }))
        .collect();
    let mut obj = json!({
        "schemas": [SCIM_GROUP_SCHEMA],
        "id": id.to_string(),
        "displayName": name,
        "members": member_objs,
        "meta": { "resourceType": "Group" },
    });
    if let Some(ext) = external_id
        && let Some(map) = obj.as_object_mut()
    {
        map.insert("externalId".to_owned(), Value::String(ext.to_owned()));
    }
    obj
}

pub(crate) async fn service_provider_config(_state: Inject<VaelspireState>) -> Response {
    scim_json(
        StatusCode::OK,
        json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
            "patch": { "supported": true },
            "bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
            "filter": { "supported": false, "maxResults": 500 },
            "changePassword": { "supported": false },
            "sort": { "supported": false },
            "etag": { "supported": false },
            "authenticationSchemes": [{
                "type": "oauthbearertoken",
                "name": "Per-Org SCIM Token / API Key",
                "description": "Authenticate SCIM requests using vs_scim_... bearer tokens, API keys, or admin sessions."
            }]
        }),
    )
}

const MAX_SCIM_MEMBERS_PER_OP: usize = 1000;

fn scim_pagination(request: &Request) -> (u64, u64) {
    let qp = query_params(request);
    let start_index = qp
        .get("startIndex")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(1)
        .clamp(1, 100_000);
    let count = qp
        .get("count")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(100)
        .clamp(1, 500);
    (start_index, count)
}

pub(crate) async fn list_users(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return scim_error(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let auth = match authorize_scim(&*pool, &auth, &request).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    state.metrics.record_scim_op();
    let (start_index, count) = scim_pagination(&request);
    let page = ((start_index - 1) / count) + 1;
    let Ok(paged) = VaelUserModel::for_tenant(&*pool, auth.tenant_id())
        .paginate(page, count)
        .await
    else {
        return scim_error(StatusCode::INTERNAL_SERVER_ERROR, "store failure");
    };
    let slice_skip = usize::try_from((start_index - 1) % count).unwrap_or(0);
    let resources: Vec<Value> = paged
        .items
        .iter()
        .skip(slice_skip)
        .map(user_to_scim)
        .collect();
    scim_json(
        StatusCode::OK,
        json!({
            "schemas": [SCIM_LIST_SCHEMA],
            "totalResults": paged.total,
            "startIndex": start_index,
            "itemsPerPage": resources.len(),
            "Resources": resources,
        }),
    )
}

pub(crate) async fn get_user(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return scim_error(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let auth = match authorize_scim(&*pool, &auth, &request).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    state.metrics.record_scim_op();
    let Some(raw_id) = request.route("id") else {
        return scim_error(StatusCode::BAD_REQUEST, "missing user id");
    };
    let Ok(uid) = Id::parse_str(raw_id) else {
        return scim_error(StatusCode::BAD_REQUEST, "invalid user identifier");
    };
    match VaelUserModel::find_by_id(&*pool, uid).await {
        Ok(Some(user)) if user.tenant_id == auth.tenant_id() => {
            scim_json(StatusCode::OK, user_to_scim(&user))
        }
        Ok(_) => scim_error(StatusCode::NOT_FOUND, "user not found"),
        Err(_) => scim_error(StatusCode::INTERNAL_SERVER_ERROR, "store failure"),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScimCreateUserBody {
    user_name: String,
    #[serde(default)]
    password: Option<String>,
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn create_user(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return scim_error(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let auth = match authorize_scim(&*pool, &auth, &request).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    state.metrics.record_scim_op();
    let body: ScimCreateUserBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(r) => return r,
    };

    let org_policy = load_org_policy(&*pool, auth.tenant_id()).await;
    let verified_domains = load_verified_domains(&*pool, auth.tenant_id()).await;
    if let Err(reason) =
        validate_email_against_policy(&body.user_name, org_policy.email_policy, &verified_domains)
    {
        return scim_error(StatusCode::BAD_REQUEST, reason);
    }
    if state.config.enable_bots {
        let decision =
            crate::bots::evaluate_email_access(&*pool, auth.tenant_id(), &body.user_name, false)
                .await;
        if !decision.allowed {
            state.metrics.record_email_policy_blocked();
            crate::alerts::notify_anomaly_with_metrics(
                state.alerts.as_ref(),
                Some(&state.metrics),
                crate::security::AnomalyKind::BlockedEmailAttempt,
                None,
                Some(&body.user_name),
                None,
                state.config.pii_log_mode,
                state.config.audit_ip_mode,
            );
            return scim_error(
                StatusCode::FORBIDDEN,
                decision
                    .block_reason
                    .as_deref()
                    .unwrap_or("email or domain blocked by policy"),
            );
        }
    }

    let raw_pw = if let Some(pw) = body.password {
        pw
    } else {
        let mut rnd = [0_u8; 24];
        if getrandom::fill(&mut rnd).is_err() {
            return scim_error(StatusCode::INTERNAL_SERVER_ERROR, "rng failure");
        }
        URL_SAFE_NO_PAD.encode(rnd)
    };

    let Ok(Ok(hash)) = tokio::task::spawn_blocking(move || hash_password(raw_pw.as_bytes())).await
    else {
        return scim_error(StatusCode::BAD_REQUEST, "invalid password");
    };
    let engine = auth.engine();
    let Ok(user) = engine
        .call()
        .sign_up(
            auth.tenant_id(),
            &body.user_name,
            &hash,
            Timestamp::now_utc(),
        )
        .await
    else {
        return scim_error(StatusCode::CONFLICT, "unable to provision user");
    };

    if state.config.enable_bots
        && let Ok(Some(_)) =
            crate::bots::auto_tag_user_if_bot(&*pool, auth.tenant_id(), user.id, &user.email).await
    {
        state.metrics.record_bot_registration();
        crate::alerts::notify_anomaly_with_metrics(
            state.alerts.as_ref(),
            Some(&state.metrics),
            crate::security::AnomalyKind::BotAccountRegistered,
            Some(user.id),
            Some(&user.email),
            None,
            state.config.pii_log_mode,
            state.config.audit_ip_mode,
        );
    }

    tracing::info!(
        user_id = %user.id,
        email = %format_email_for_log(&user.email, state.config.pii_log_mode),
        "scim user provisioned"
    );
    scim_json(
        StatusCode::CREATED,
        json!({
            "schemas": [SCIM_USER_SCHEMA],
            "id": user.id.to_string(),
            "userName": user.email,
            "active": true,
            "emails": [{ "value": user.email, "primary": true }],
        }),
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScimPatchOp {
    #[serde(rename = "Operations", default)]
    operations: Vec<ScimOperation>,
}

#[derive(Deserialize)]
struct ScimOperation {
    op: String,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    value: Value,
}

pub(crate) async fn patch_user(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return scim_error(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let auth = match authorize_scim(&*pool, &auth, &request).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    state.metrics.record_scim_op();
    let Some(raw_id) = request.route("id") else {
        return scim_error(StatusCode::BAD_REQUEST, "missing user id");
    };
    let Ok(uid) = Id::parse_str(raw_id) else {
        return scim_error(StatusCode::BAD_REQUEST, "invalid user identifier");
    };
    let body: ScimPatchOp = match parse_json_body(request).await {
        Ok(b) => b,
        Err(r) => return r,
    };

    let deactivate = body.operations.iter().any(|op| {
        op.op.eq_ignore_ascii_case("replace")
            && (op.value.get("active").and_then(Value::as_bool) == Some(false)
                || (op.path.as_deref() == Some("active") && op.value.as_bool() == Some(false)))
    });
    if deactivate {
        let Ok(true) = erase_user_gdpr(&*pool, &auth, auth.tenant_id(), uid).await else {
            return scim_error(StatusCode::NOT_FOUND, "user not found");
        };
        return scim_json(
            StatusCode::OK,
            json!({
                "schemas": [SCIM_USER_SCHEMA],
                "id": uid.to_string(),
                "active": false,
            }),
        );
    }

    match VaelUserModel::find_by_id(&*pool, uid).await {
        Ok(Some(user)) if user.tenant_id == auth.tenant_id() => {
            scim_json(StatusCode::OK, user_to_scim(&user))
        }
        Ok(_) => scim_error(StatusCode::NOT_FOUND, "user not found"),
        Err(_) => scim_error(StatusCode::INTERNAL_SERVER_ERROR, "store failure"),
    }
}

pub(crate) async fn delete_user(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return scim_error(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let auth = match authorize_scim(&*pool, &auth, &request).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    state.metrics.record_scim_op();
    let Some(raw_id) = request.route("id") else {
        return scim_error(StatusCode::BAD_REQUEST, "missing user id");
    };
    let Ok(uid) = Id::parse_str(raw_id) else {
        return scim_error(StatusCode::BAD_REQUEST, "invalid user identifier");
    };
    match erase_user_gdpr(&*pool, &auth, auth.tenant_id(), uid).await {
        Ok(true) => no_content(),
        Ok(false) => scim_error(StatusCode::NOT_FOUND, "user not found"),
        Err(_) => scim_error(StatusCode::INTERNAL_SERVER_ERROR, "store failure"),
    }
}

#[derive(Deserialize)]
struct ScimMemberRef {
    value: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScimCreateGroupBody {
    display_name: String,
    #[serde(default)]
    external_id: Option<String>,
    #[serde(default)]
    members: Vec<ScimMemberRef>,
}

async fn load_group_members(pool: &dyn Pool, gid: Id) -> Vec<Id> {
    let Ok(gp) = id_param(gid) else {
        return Vec::new();
    };
    let Ok(rows) = fetch_all(
        pool,
        "SELECT user_id FROM vs_group_member WHERE group_id = ?",
        &[gp],
    )
    .await
    else {
        return Vec::new();
    };
    rows.iter()
        .filter_map(|r| decode_id_cell(r, "user_id").ok())
        .collect()
}

async fn load_groups_members_batch(pool: &dyn Pool, gids: &[Id]) -> BTreeMap<Id, Vec<Id>> {
    let mut map: BTreeMap<Id, Vec<Id>> = BTreeMap::new();
    for chunk in gids.chunks(256) {
        let placeholders = vec!["?"; chunk.len()].join(", ");
        let sql = format!(
            "SELECT group_id, user_id FROM vs_group_member WHERE group_id IN ({placeholders})"
        );
        let mut params = Vec::with_capacity(chunk.len());
        for gid in chunk {
            if let Ok(gp) = id_param(*gid) {
                params.push(gp);
            }
        }
        if params.len() != chunk.len() {
            continue;
        }
        if let Ok(rows) = fetch_all(pool, &sql, &params).await {
            for r in rows {
                if let (Ok(gid), Ok(uid)) = (
                    decode_id_cell(&r, "group_id"),
                    decode_id_cell(&r, "user_id"),
                ) {
                    map.entry(gid).or_default().push(uid);
                }
            }
        }
    }
    map
}

async fn filter_users_in_tenant(pool: &dyn Pool, tenant_id: Id, candidate_ids: &[Id]) -> Vec<Id> {
    let mut allowed = HashSet::new();
    let Ok(tid) = id_param(tenant_id) else {
        return Vec::new();
    };
    for chunk in candidate_ids.chunks(256) {
        let placeholders = vec!["?"; chunk.len()].join(", ");
        let sql =
            format!("SELECT id FROM auth_user WHERE tenant_id = ? AND id IN ({placeholders})");
        let mut params = Vec::with_capacity(1 + chunk.len());
        params.push(tid.clone());
        for uid in chunk {
            if let Ok(up) = id_param(*uid) {
                params.push(up);
            }
        }
        if params.len() != 1 + chunk.len() {
            continue;
        }
        if let Ok(rows) = fetch_all(pool, &sql, &params).await {
            for r in rows {
                if let Ok(uid) = decode_id_cell(&r, "id") {
                    allowed.insert(uid);
                }
            }
        }
    }
    candidate_ids
        .iter()
        .copied()
        .filter(|id| allowed.contains(id))
        .collect()
}

pub(crate) async fn list_groups(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return scim_error(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let auth = match authorize_scim(&*pool, &auth, &request).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    state.metrics.record_scim_op();
    let (start_index, count) = scim_pagination(&request);
    let offset = start_index - 1;
    let Ok(tid) = id_param(auth.tenant_id()) else {
        return scim_error(StatusCode::INTERNAL_SERVER_ERROR, "store failure");
    };
    let total = fetch_one(
        &*pool,
        "SELECT COUNT(*) AS cnt FROM vs_group WHERE tenant_id = ?",
        std::slice::from_ref(&tid),
    )
    .await
    .ok()
    .and_then(|r| r.read::<i64>("cnt").ok())
    .unwrap_or(0);
    let paged_sql = match pool.dialect() {
        Some(Dialect::Mssql) => format!(
            "SELECT id, name, external_id FROM vs_group WHERE tenant_id = ? \
             ORDER BY name ASC OFFSET {offset} ROWS FETCH NEXT {count} ROWS ONLY"
        ),
        _ => format!(
            "SELECT id, name, external_id FROM vs_group WHERE tenant_id = ? \
             ORDER BY name ASC LIMIT {count} OFFSET {offset}"
        ),
    };
    let Ok(rows) = fetch_all(&*pool, &paged_sql, &[tid]).await else {
        return scim_error(StatusCode::INTERNAL_SERVER_ERROR, "store failure");
    };
    let mut group_metas = Vec::with_capacity(rows.len());
    let mut gids = Vec::with_capacity(rows.len());
    for row in rows {
        if let Ok(gid) = decode_id_cell(&row, "id") {
            let name = row.read::<String>("name").unwrap_or_default();
            let ext = row
                .read::<String>("external_id")
                .ok()
                .filter(|s| !s.is_empty());
            gids.push(gid);
            group_metas.push((gid, name, ext));
        }
    }
    let mut members_by_group = load_groups_members_batch(&*pool, &gids).await;
    let resources: Vec<Value> = group_metas
        .into_iter()
        .map(|(gid, name, ext)| {
            let members = members_by_group.remove(&gid).unwrap_or_default();
            group_to_scim(gid, &name, ext.as_deref(), &members)
        })
        .collect();
    scim_json(
        StatusCode::OK,
        json!({
            "schemas": [SCIM_LIST_SCHEMA],
            "totalResults": total,
            "startIndex": start_index,
            "itemsPerPage": resources.len(),
            "Resources": resources,
        }),
    )
}

pub(crate) async fn create_group(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return scim_error(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let auth = match authorize_scim(&*pool, &auth, &request).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    state.metrics.record_scim_op();
    let body: ScimCreateGroupBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    if body.members.len() > MAX_SCIM_MEMBERS_PER_OP {
        return scim_error(
            StatusCode::BAD_REQUEST,
            "too many members in single SCIM request",
        );
    }
    let name = body.display_name.trim();
    if name.is_empty() || name.len() > 128 {
        return scim_error(StatusCode::BAD_REQUEST, "invalid displayName");
    }
    let gid = Id::now_v7();
    let now = Timestamp::now_utc().to_string();
    let ext = body
        .external_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let candidate_ids: Vec<Id> = body
        .members
        .iter()
        .filter_map(|m| Id::parse_str(&m.value).ok())
        .collect();
    let valid_members = filter_users_in_tenant(&*pool, auth.tenant_id(), &candidate_ids).await;
    let Ok(params) = (|| -> Result<_, neotales_dbapi::DbError> {
        Ok([
            id_param(gid)?,
            id_param(auth.tenant_id())?,
            text_param(name)?,
            opt_text_param(ext)?,
            text_param(&now)?,
        ])
    })() else {
        return scim_error(StatusCode::INTERNAL_SERVER_ERROR, "store failure");
    };
    let Ok(mut session) = pool.acquire_async().await else {
        return scim_error(StatusCode::INTERNAL_SERVER_ERROR, "store failure");
    };
    let Ok(mut tx) = session.begin_async(TxOptions::default()).await else {
        return scim_error(StatusCode::INTERNAL_SERVER_ERROR, "store failure");
    };
    let ins_group = dialect_sql(
        &*pool,
        "INSERT INTO vs_group (id, tenant_id, name, external_id, created_at) VALUES (?, ?, ?, ?, ?)",
    );
    if tx
        .execute_async(&ins_group, QueryOptions::new().bind_all(&params))
        .await
        .is_err()
    {
        return scim_error(StatusCode::CONFLICT, "group already exists");
    }
    if let Ok(gp) = id_param(gid) {
        let insert_member_sql = render_insert_ignore(
            pool.dialect(),
            "vs_group_member",
            &["group_id", "user_id"],
            &["group_id", "user_id"],
        );
        for uid in &valid_members {
            if let Ok(up) = id_param(*uid) {
                let _ = tx
                    .execute_async(
                        &insert_member_sql,
                        QueryOptions::new().bind_all(&[gp.clone(), up]),
                    )
                    .await;
            }
        }
    }
    if tx.commit_async().await.is_err() {
        return scim_error(StatusCode::INTERNAL_SERVER_ERROR, "store failure");
    }
    scim_json(
        StatusCode::CREATED,
        group_to_scim(gid, name, ext, &valid_members),
    )
}

pub(crate) async fn get_group(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return scim_error(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let auth = match authorize_scim(&*pool, &auth, &request).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    state.metrics.record_scim_op();
    let Some(raw_id) = request.route("id") else {
        return scim_error(StatusCode::BAD_REQUEST, "missing group id");
    };
    let Ok(gid) = Id::parse_str(raw_id) else {
        return scim_error(StatusCode::BAD_REQUEST, "invalid group identifier");
    };
    let (Ok(tid), Ok(gp)) = (id_param(auth.tenant_id()), id_param(gid)) else {
        return scim_error(StatusCode::INTERNAL_SERVER_ERROR, "store failure");
    };
    let Ok(row) = fetch_one(
        &*pool,
        "SELECT name, external_id FROM vs_group WHERE tenant_id = ? AND id = ? LIMIT 1",
        &[tid, gp],
    )
    .await
    else {
        return scim_error(StatusCode::NOT_FOUND, "group not found");
    };
    let name = row.read::<String>("name").unwrap_or_default();
    let ext = row
        .read::<String>("external_id")
        .ok()
        .filter(|s| !s.is_empty());
    let members = load_group_members(&*pool, gid).await;
    scim_json(
        StatusCode::OK,
        group_to_scim(gid, &name, ext.as_deref(), &members),
    )
}

async fn sync_group_member_list(
    pool: &dyn Pool,
    tenant_id: Id,
    gp: &Parameter,
    arr: &[Value],
    remove: bool,
) -> Result<(), &'static str> {
    if arr.len() > MAX_SCIM_MEMBERS_PER_OP {
        return Err("too many members in single SCIM operation");
    }
    let raw_ids: Vec<Id> = arr
        .iter()
        .filter_map(|item| item.get("value").and_then(Value::as_str))
        .filter_map(|val| Id::parse_str(val).ok())
        .collect();
    let target_ids = if remove {
        raw_ids
    } else {
        filter_users_in_tenant(pool, tenant_id, &raw_ids).await
    };
    let Ok(mut session) = pool.acquire_async().await else {
        return Err("store failure");
    };
    let Ok(mut tx) = session.begin_async(TxOptions::default()).await else {
        return Err("store failure");
    };
    let sql = if remove {
        dialect_sql(
            pool,
            "DELETE FROM vs_group_member WHERE group_id = ? AND user_id = ?",
        )
        .into_owned()
    } else {
        render_insert_ignore(
            pool.dialect(),
            "vs_group_member",
            &["group_id", "user_id"],
            &["group_id", "user_id"],
        )
    };
    for uid in target_ids {
        if let Ok(up) = id_param(uid) {
            let _ = tx
                .execute_async(&sql, QueryOptions::new().bind_all(&[gp.clone(), up]))
                .await;
        }
    }
    tx.commit_async().await.map_err(|_| "store failure")
}

pub(crate) async fn patch_group(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return scim_error(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let auth = match authorize_scim(&*pool, &auth, &request).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    state.metrics.record_scim_op();
    let Some(raw_id) = request.route("id") else {
        return scim_error(StatusCode::BAD_REQUEST, "missing group id");
    };
    let Ok(gid) = Id::parse_str(raw_id) else {
        return scim_error(StatusCode::BAD_REQUEST, "invalid group identifier");
    };
    let body: ScimPatchOp = match parse_json_body(request).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let (Ok(tid), Ok(gp)) = (id_param(auth.tenant_id()), id_param(gid)) else {
        return scim_error(StatusCode::INTERNAL_SERVER_ERROR, "store failure");
    };
    let Ok(row) = fetch_one(
        &*pool,
        "SELECT name, external_id FROM vs_group WHERE tenant_id = ? AND id = ? LIMIT 1",
        &[tid, gp.clone()],
    )
    .await
    else {
        return scim_error(StatusCode::NOT_FOUND, "group not found");
    };

    for op in &body.operations {
        let targets_members = op.path.as_deref().is_some_and(|p| p.contains("members"));
        if targets_members && op.op.eq_ignore_ascii_case("replace") {
            let _ = exec(
                &*pool,
                "DELETE FROM vs_group_member WHERE group_id = ?",
                std::slice::from_ref(&gp),
            )
            .await;
            if let Some(arr) = op.value.as_array()
                && let Err(msg) =
                    sync_group_member_list(&*pool, auth.tenant_id(), &gp, arr, false).await
            {
                return scim_error(StatusCode::BAD_REQUEST, msg);
            }
        } else if (op.op.eq_ignore_ascii_case("add") || op.op.eq_ignore_ascii_case("replace"))
            && let Some(arr) = op.value.as_array()
        {
            if let Err(msg) =
                sync_group_member_list(&*pool, auth.tenant_id(), &gp, arr, false).await
            {
                return scim_error(StatusCode::BAD_REQUEST, msg);
            }
        } else if op.op.eq_ignore_ascii_case("remove")
            && let Some(arr) = op.value.as_array()
            && let Err(msg) = sync_group_member_list(&*pool, auth.tenant_id(), &gp, arr, true).await
        {
            return scim_error(StatusCode::BAD_REQUEST, msg);
        }
    }

    let name = row.read::<String>("name").unwrap_or_default();
    let ext = row
        .read::<String>("external_id")
        .ok()
        .filter(|s| !s.is_empty());
    let members = load_group_members(&*pool, gid).await;
    scim_json(
        StatusCode::OK,
        group_to_scim(gid, &name, ext.as_deref(), &members),
    )
}

pub(crate) async fn delete_group(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return scim_error(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let auth = match authorize_scim(&*pool, &auth, &request).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    state.metrics.record_scim_op();
    let Some(raw_id) = request.route("id") else {
        return scim_error(StatusCode::BAD_REQUEST, "missing group id");
    };
    let Ok(gid) = Id::parse_str(raw_id) else {
        return scim_error(StatusCode::BAD_REQUEST, "invalid group identifier");
    };
    let (Ok(tid), Ok(gp)) = (id_param(auth.tenant_id()), id_param(gid)) else {
        return scim_error(StatusCode::INTERNAL_SERVER_ERROR, "store failure");
    };
    if fetch_one(
        &*pool,
        "SELECT id FROM vs_group WHERE tenant_id = ? AND id = ? LIMIT 1",
        &[tid.clone(), gp.clone()],
    )
    .await
    .is_err()
    {
        return scim_error(StatusCode::NOT_FOUND, "group not found");
    }
    let Ok(mut session) = pool.acquire_async().await else {
        return scim_error(StatusCode::INTERNAL_SERVER_ERROR, "store failure");
    };
    let Ok(mut tx) = session.begin_async(TxOptions::default()).await else {
        return scim_error(StatusCode::INTERNAL_SERVER_ERROR, "store failure");
    };
    let del_members = dialect_sql(&*pool, "DELETE FROM vs_group_member WHERE group_id = ?");
    let del_roles = dialect_sql(&*pool, "DELETE FROM vs_group_role WHERE group_id = ?");
    let del_group = dialect_sql(
        &*pool,
        "DELETE FROM vs_group WHERE tenant_id = ? AND id = ?",
    );
    if tx
        .execute_async(
            &del_members,
            QueryOptions::new().bind_all(std::slice::from_ref(&gp)),
        )
        .await
        .is_err()
        || tx
            .execute_async(
                &del_roles,
                QueryOptions::new().bind_all(std::slice::from_ref(&gp)),
            )
            .await
            .is_err()
    {
        return scim_error(StatusCode::INTERNAL_SERVER_ERROR, "store failure");
    }
    let Ok(affected) = tx
        .execute_async(&del_group, QueryOptions::new().bind_all(&[tid, gp]))
        .await
    else {
        return scim_error(StatusCode::INTERNAL_SERVER_ERROR, "store failure");
    };
    if tx.commit_async().await.is_err() {
        return scim_error(StatusCode::INTERNAL_SERVER_ERROR, "store failure");
    }
    if affected == 0 {
        scim_error(StatusCode::NOT_FOUND, "group not found")
    } else {
        no_content()
    }
}
