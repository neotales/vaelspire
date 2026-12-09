//! GDPR Right of Access (`GET /account/export`) and Right to Erasure
//! (`DELETE /account/erase`, `POST /admin/gdpr/erase/{user_id}`) preserving append-only
//! `auth_audit` integrity via pseudonymous `actor_id`.

use laravel::axum::http::{HeaderValue, StatusCode, header};
use laravel::container::Inject;
use laravel::http::{Request, Response};
use neotales_dbapi::{Dialect, Pool};
use serde_json::{Value, json};
use vaelx_auth_core::privacy::{erased_email_for_user, format_email_for_log};
use vaelx_auth_core::{AuditEvent, AuthStore as _, Id, Timestamp};
use vaelx_laravel_auth::{VaelAuth, VaelUserModel};
use vaelx_laravel_dbapi::DbapiManager;

use crate::alerts::notify_gdpr_erasure;
use crate::ext_store::{decode_id_cell, exec, fetch_all, fetch_one, id_param};
use crate::http_util::{fail, ok_json, query_params, require_admin, require_user};
use crate::rbac::resolve_effective_access;
use crate::state::VaelspireState;

/// Anonymizes PII for `user_id` via `AuthStore::delete_user` (revoking sessions, API keys,
/// passkeys, and writing pseudonymous `auth_audit`), and removes `vs_group_member` &
/// `vs_user_role` links cleanly.
///
/// # Errors
/// Returns an error string on store/database failure.
pub async fn erase_user_gdpr(
    pool: &dyn Pool,
    auth: &VaelAuth,
    tenant_id: Id,
    user_id: Id,
) -> Result<bool, String> {
    let Some(user) = VaelUserModel::find_by_id(pool, user_id)
        .await
        .map_err(|e| format!("failed to look up user for erasure: {e}"))?
    else {
        return Ok(false);
    };
    if user.tenant_id != tenant_id {
        return Ok(false);
    }

    let now = Timestamp::now_utc();
    let anonymized_email = erased_email_for_user(user_id);
    if let Err(err) = auth
        .store()
        .change_email(user_id, tenant_id, &anonymized_email, None, now)
        .await
    {
        return Err(format!("failed to anonymize user email: {err:?}"));
    }
    let audit = AuditEvent {
        id: Id::now_v7(),
        tenant_id: Some(tenant_id),
        actor_id: Some(user_id),
        action: "auth.user.gdpr_erased".to_owned(),
        outcome: "ok".to_owned(),
        fields: Vec::new(),
    };

    if auth
        .store()
        .delete_user(user_id, Some(audit), now)
        .await
        .is_err()
    {
        return Ok(false);
    }

    let tid = id_param(tenant_id).map_err(|e| format!("parameter error: {e}"))?;
    let uid = id_param(user_id).map_err(|e| format!("parameter error: {e}"))?;
    exec(
        pool,
        "DELETE FROM vs_group_member WHERE user_id = ? AND group_id IN (SELECT id FROM vs_group WHERE tenant_id = ?)",
        &[uid.clone(), tid.clone()],
    )
    .await
    .map_err(|e| format!("failed to clear group memberships: {e}"))?;
    exec(
        pool,
        "DELETE FROM vs_user_role WHERE tenant_id = ? AND user_id = ?",
        &[tid, uid],
    )
    .await
    .map_err(|e| format!("failed to clear role assignments: {e}"))?;

    let _ = crate::bots::suspend_bots_owned_by(
        pool,
        tenant_id,
        user_id,
        "owner account deactivated or erased",
    )
    .await;

    Ok(true)
}

/// Builds a GDPR Article 20 Right-of-Access portable JSON bundle for `user_id` with default pagination.
///
/// # Errors
/// Returns [`neotales_dbapi::DbError`] on database query failure.
pub async fn build_user_export(
    pool: &dyn Pool,
    auth: &VaelAuth,
    tenant_id: Id,
    user_id: Id,
) -> Result<Option<Value>, neotales_dbapi::DbError> {
    build_user_export_paged(pool, auth, tenant_id, user_id, 100, 0).await
}

/// Builds a GDPR Article 20 portable JSON export with paginated audit trail (`limit <= 1000`).
///
/// # Errors
/// Returns [`neotales_dbapi::DbError`] on database query failure.
pub async fn build_user_export_paged(
    pool: &dyn Pool,
    auth: &VaelAuth,
    tenant_id: Id,
    user_id: Id,
    limit: u64,
    offset: u64,
) -> Result<Option<Value>, neotales_dbapi::DbError> {
    let clamped_limit = limit.clamp(1, 1000);
    let clamped_offset = offset.min(100_000);
    let Some(user) = VaelUserModel::find_by_id(pool, user_id).await? else {
        return Ok(None);
    };
    if user.tenant_id != tenant_id {
        return Ok(None);
    }

    let now = Timestamp::now_utc();
    let sessions = auth
        .store()
        .list_sessions(user_id, now)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|s| {
            json!({
                "id": s.id.to_string(),
                "expires_at": s.expires_at.to_string(),
            })
        })
        .collect::<Vec<_>>();

    let api_keys = auth
        .list_api_keys(user_id)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|k| {
            json!({
                "id": k.id.to_string(),
                "name": k.name,
                "prefix": k.prefix,
                "scopes": k.scopes,
            })
        })
        .collect::<Vec<_>>();

    let (audit_total, audit_events) =
        load_paged_audit_events(pool, user_id, clamped_limit, clamped_offset).await?;

    let access = resolve_effective_access(pool, tenant_id, user_id, None)
        .await
        .unwrap_or_default();

    Ok(Some(json!({
        "gdpr_article": "Article 20 - Right to Data Portability",
        "exported_at": now.to_string(),
        "user": {
            "id": user.id.to_string(),
            "tenant_id": user.tenant_id.to_string(),
            "email": user.email,
            "status": user.status,
            "created_at": user.created_at,
        },
        "rbac": access,
        "sessions": sessions,
        "api_keys": api_keys,
        "audit_total": audit_total,
        "audit_pagination": {
            "limit": clamped_limit,
            "offset": clamped_offset,
            "total": audit_total,
        },
        "audit_events": audit_events,
    })))
}

async fn load_paged_audit_events(
    pool: &dyn Pool,
    user_id: Id,
    clamped_limit: u64,
    offset: u64,
) -> Result<(i64, Vec<Value>), neotales_dbapi::DbError> {
    let uid_p = id_param(user_id)?;
    let audit_total = fetch_one(
        pool,
        "SELECT COUNT(*) AS cnt FROM auth_audit WHERE actor_id = ?",
        std::slice::from_ref(&uid_p),
    )
    .await
    .ok()
    .and_then(|r| r.read::<i64>("cnt").ok())
    .unwrap_or(0);

    let paged_sql = match pool.dialect() {
        Some(Dialect::Mssql) => format!(
            "SELECT id, action, outcome, ip, created_at FROM auth_audit WHERE actor_id = ? \
             ORDER BY created_at DESC OFFSET {offset} ROWS FETCH NEXT {clamped_limit} ROWS ONLY"
        ),
        _ => format!(
            "SELECT id, action, outcome, ip, created_at FROM auth_audit WHERE actor_id = ? \
             ORDER BY created_at DESC LIMIT {clamped_limit} OFFSET {offset}"
        ),
    };
    let audit_rows = fetch_all(pool, &paged_sql, &[uid_p])
        .await
        .unwrap_or_default();
    let audit_events = audit_rows
        .iter()
        .filter_map(|r| {
            let aid = decode_id_cell(r, "id").ok()?;
            let created_at = r
                .read::<i64>("created_at")
                .ok()
                .and_then(|micros| {
                    Timestamp::from_unix_timestamp_nanos(i128::from(micros) * 1_000).ok()
                })
                .map(|t| t.to_string())
                .or_else(|| r.read::<String>("created_at").ok());
            Some(json!({
                "id": aid.to_string(),
                "action": r.read::<String>("action").ok(),
                "outcome": r.read::<String>("outcome").ok(),
                "ip": r.read::<String>("ip").ok(),
                "created_at": created_at,
            }))
        })
        .collect();
    Ok((audit_total, audit_events))
}

pub(crate) async fn export_own_account(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let (auth, user) = match require_user(&auth, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let qp = query_params(&request);
    let limit = qp
        .get("limit")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(100);
    let offset = qp
        .get("offset")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
        .min(100_000);
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    state.metrics.record_gdpr_export();
    match build_user_export_paged(&*pool, &auth, auth.tenant_id(), user.id, limit, offset).await {
        Ok(Some(bundle)) => ok_json(bundle),
        Ok(None) => fail(StatusCode::NOT_FOUND, "user not found"),
        Err(_) => fail(StatusCode::INTERNAL_SERVER_ERROR, "export failed"),
    }
}

pub(crate) async fn erase_own_account(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let (auth, user) = match require_user(&auth, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let Ok(erased) = erase_user_gdpr(&*pool, &auth, auth.tenant_id(), user.id).await else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "erasure failed");
    };
    if !erased {
        return fail(StatusCode::NOT_FOUND, "user not found");
    }

    state.metrics.record_gdpr_erasure();
    notify_gdpr_erasure(state.alerts.as_ref(), user.id, "self_service");
    tracing::info!(
        user_id = %user.id,
        erased_email = %format_email_for_log(&erased_email_for_user(user.id), state.config.pii_log_mode),
        "user completed GDPR self-erasure"
    );

    let mut resp = ok_json(json!({
        "status": "erased",
        "user_id": user.id.to_string(),
        "audit_preserved": true,
    }));
    if let Ok(hv) = HeaderValue::from_str(&auth.format_cleared_session_cookie()) {
        resp.headers_mut().append(header::SET_COOKIE, hv);
    }
    resp
}

pub(crate) async fn admin_erase_user(
    state: Inject<VaelspireState>,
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
    let Some(raw_uid) = request.route("user_id") else {
        return fail(StatusCode::BAD_REQUEST, "missing user_id");
    };
    let Ok(uid) = Id::parse_str(raw_uid) else {
        return fail(StatusCode::BAD_REQUEST, "invalid user_id");
    };
    match erase_user_gdpr(&*pool, &auth, auth.tenant_id(), uid).await {
        Ok(true) => {
            state.metrics.record_gdpr_erasure();
            notify_gdpr_erasure(state.alerts.as_ref(), uid, "admin");
            ok_json(json!({
                "status": "erased",
                "user_id": uid.to_string(),
                "audit_preserved": true,
            }))
        }
        Ok(false) => fail(StatusCode::NOT_FOUND, "user not found"),
        Err(_) => fail(StatusCode::INTERNAL_SERVER_ERROR, "erasure failed"),
    }
}
