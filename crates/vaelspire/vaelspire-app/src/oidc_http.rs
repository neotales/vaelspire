//! OIDC 1.0, OAuth 2.0 (`Ed25519` JWS), persistent client CRUD (`vs_oidc_client`),
//! interactive authorization & consent endpoints, and `/oauth2/userinfo` RBAC claims.

use laravel::axum::Json;
use laravel::axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use laravel::axum::response::IntoResponse as _;
use laravel::container::Inject;
use laravel::http::{Request, Response};
use neotales_dbapi::Pool;
use serde::Deserialize;
use serde_json::json;
use subtle::ConstantTimeEq as _;
use vaelx_auth_core::{Id, Timestamp};
use vaelx_auth_oidc::{
    AuthorizeRequest, AuthorizeSubject, GrantType, OidcClient, OidcError, OidcProvider,
    RegisterClientInput,
};
use vaelx_laravel_auth::VaelAuth;
use vaelx_laravel_dbapi::DbapiManager;

use crate::agent_oauth::{
    self, ActorClaim, DpopVerifyError, MintAgentJwtInput, TokenExchangeInput, attenuate_scopes,
    authenticate_private_key_jwt, dpop_nonce_error_response, endpoint_allowed_htus,
    extract_auth_token, maybe_insert_dpop_nonce_header, mint_agent_jwt, parse_client_jwks_fields,
    protected_resource_metadata_url, resolve_active_client, revoke_agent_jti_persisted,
    store_auth_code_binding, take_auth_code_binding, validate_dpop_jkt, validate_resource_uri,
    verify_agent_jwt_active, verify_agent_request_dpop, verify_dpop_proof,
};
use crate::alerts::notify_anomaly;
use crate::bots::{
    AccountKind, OidcClientMeta, enforce_bot_policy_ceilings, load_bot_policy, load_client_meta,
    load_client_meta_for_tenant, load_user_account_meta, save_client_meta,
};
use crate::config::{join_route_path, normalize_prefix};
use crate::ext_store::{
    decode_id_cell, exec, exec_upsert, fetch_all, i64_param, id_param, opt_bytes_param, text_param,
};
use crate::http_util::{
    authenticate_request, created_json, fail, no_content, ok_json, parse_basic_auth,
    parse_form_or_json, parse_json_body, query_params, require_admin, require_user,
    resolve_headers_auth, resolve_request_auth, resolve_user_email,
};
use crate::rbac::resolve_effective_access;
use crate::security::AnomalyKind;
use crate::state::VaelspireState;

/// Reloads all persisted OIDC clients from `vs_oidc_client` into `oidc` at startup.
///
/// # Errors
/// Returns [`neotales_dbapi::DbError`] on database read failure.
pub async fn load_persisted_clients(
    pool: &dyn Pool,
    oidc: &OidcProvider,
) -> Result<usize, neotales_dbapi::DbError> {
    let rows = fetch_all(
        pool,
        "SELECT client_id, tenant_id, name, secret_digest, redirect_uris_json, \
         allowed_scopes_json, grant_types_json, require_pkce FROM vs_oidc_client",
        &[],
    )
    .await?;
    let mut loaded = 0_usize;
    for row in rows {
        let Ok(client_id) = row.read::<String>("client_id") else {
            continue;
        };
        let Ok(tenant_id) = decode_id_cell(&row, "tenant_id") else {
            continue;
        };
        let name = row.read::<String>("name").unwrap_or_default();
        let secret_digest = row
            .read::<Vec<u8>>("secret_digest")
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok());
        let redirect_uris: Vec<String> = row
            .read::<String>("redirect_uris_json")
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        let allowed_scopes: Vec<String> = row
            .read::<String>("allowed_scopes_json")
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        let grant_types: Vec<GrantType> = row
            .read::<String>("grant_types_json")
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(default_grant_types);
        let require_pkce = row.read::<i64>("require_pkce").unwrap_or(1) != 0;

        let client = OidcClient::from_persisted(
            client_id,
            name,
            tenant_id,
            redirect_uris,
            allowed_scopes,
            grant_types,
            secret_digest,
            require_pkce,
        );
        if oidc.restore_client(client).is_ok() {
            loaded += 1;
        }
    }
    Ok(loaded)
}

pub(crate) async fn persist_oidc_client(
    pool: &dyn Pool,
    client: &OidcClient,
) -> Result<(), neotales_dbapi::DbError> {
    let redirects = serde_json::to_string(&client.redirect_uris).unwrap_or_else(|_| "[]".into());
    let scopes = serde_json::to_string(&client.allowed_scopes).unwrap_or_else(|_| "[]".into());
    let grants = serde_json::to_string(&client.grant_types).unwrap_or_else(|_| "[]".into());
    let now = Timestamp::now_utc().to_string();
    let params = [
        text_param(&client.client_id)?,
        id_param(client.tenant_id)?,
        text_param(&client.name)?,
        i64_param(i64::from(client.is_confidential()))?,
        opt_bytes_param(client.secret_digest())?,
        text_param(&redirects)?,
        text_param(&scopes)?,
        text_param(&grants)?,
        i64_param(i64::from(client.require_pkce))?,
        text_param(&now)?,
    ];
    exec_upsert(
        pool,
        "vs_oidc_client",
        &[
            "client_id",
            "tenant_id",
            "name",
            "confidential",
            "secret_digest",
            "redirect_uris_json",
            "allowed_scopes_json",
            "grant_types_json",
            "require_pkce",
            "created_at",
        ],
        &["client_id"],
        &[
            "name",
            "confidential",
            "secret_digest",
            "redirect_uris_json",
            "allowed_scopes_json",
            "grant_types_json",
            "require_pkce",
        ],
        &params,
    )
    .await?;
    Ok(())
}

pub(crate) async fn oidc_discovery(state: Inject<VaelspireState>) -> Response {
    let mut doc = json!(state.oidc.discovery());
    let base_issuer = state.config.issuer_url.trim_end_matches('/');
    let dev_path = join_route_path(
        &state.config.routes.oidc_prefix,
        "/oauth2/device_authorization",
    );
    let prm_path = join_route_path(
        &state.config.routes.oidc_prefix,
        "/.well-known/oauth-protected-resource",
    );
    if let Some(obj) = doc.as_object_mut() {
        obj.insert(
            "device_authorization_endpoint".to_owned(),
            json!(format!("{base_issuer}{dev_path}")),
        );
        obj.insert(
            "protected_resource_metadata".to_owned(),
            json!(format!("{base_issuer}{prm_path}")),
        );
        obj.insert("resource_indicators_supported".to_owned(), json!(true));
        obj.insert(
            "client_id_metadata_document_supported".to_owned(),
            json!(state.config.enable_cimd),
        );
        obj.insert(
            "dpop_signing_alg_values_supported".to_owned(),
            json!(["ES384", "ES256", "EdDSA", "RS256"]),
        );
        obj.insert(
            "token_endpoint_auth_methods_supported".to_owned(),
            json!([
                "client_secret_basic",
                "client_secret_post",
                "private_key_jwt",
                "none"
            ]),
        );
        obj.insert(
            "token_endpoint_auth_signing_alg_values_supported".to_owned(),
            json!(["ES384", "ES256", "EdDSA", "RS256"]),
        );
        if state.config.enable_dcr {
            let reg_path = join_route_path(&state.config.routes.oidc_prefix, "/oauth2/register");
            obj.insert(
                "registration_endpoint".to_owned(),
                json!(format!("{base_issuer}{reg_path}")),
            );
        }
        let grants = obj
            .entry("grant_types_supported")
            .or_insert_with(|| json!([]));
        if let Some(arr) = grants.as_array_mut() {
            for gt in [
                agent_oauth::GRANT_DEVICE_CODE,
                agent_oauth::GRANT_TOKEN_EXCHANGE,
            ] {
                if !arr.iter().any(|v| v.as_str() == Some(gt)) {
                    arr.push(json!(gt));
                }
            }
        }
    }
    ok_json(doc)
}

pub(crate) async fn oidc_jwks(state: Inject<VaelspireState>) -> Response {
    match state.oidc.jwks() {
        Ok(jwks) => {
            let mut val = serde_json::to_value(&jwks).unwrap_or_else(|_| json!({ "keys": [] }));
            let agent_jwk = state.agent_signing_key.public_jwk();
            if let Some(keys) = val
                .get_mut("keys")
                .and_then(serde_json::Value::as_array_mut)
                && !keys.iter().any(|k| {
                    k.get("kid").and_then(serde_json::Value::as_str) == Some(&agent_jwk.kid)
                })
            {
                keys.push(json!(agent_jwk));
            }
            Response::from_http(
                (
                    StatusCode::OK,
                    [(
                        header::CACHE_CONTROL,
                        HeaderValue::from_static("public, max-age=300"),
                    )],
                    Json(val),
                )
                    .into_response(),
            )
        }
        Err(err) => oidc_error_response(&state, err),
    }
}

pub(crate) fn match_registered_redirect_uri(
    registered: &[String],
    requested: &str,
) -> Option<String> {
    if registered.iter().any(|u| u == requested) {
        return Some(requested.to_owned());
    }
    let req_url = url::Url::parse(requested).ok()?;
    if req_url.scheme() != "http" || req_url.fragment().is_some() {
        return None;
    }
    let req_host = req_url.host_str()?;
    let is_loopback_ip = matches!(req_host, "127.0.0.1" | "[::1]");
    if !is_loopback_ip || req_url.port().is_none() {
        return None;
    }
    for candidate in registered {
        let Ok(registered_url) = url::Url::parse(candidate) else {
            continue;
        };
        if registered_url.scheme() == "http"
            && registered_url.fragment().is_none()
            && registered_url.host_str() == Some(req_host)
            && registered_url.port().is_none()
            && registered_url.path() == req_url.path()
            && registered_url.query() == req_url.query()
        {
            return Some(candidate.clone());
        }
    }
    None
}

pub(crate) async fn oidc_authorize_get(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let params = query_params(&request);
    if params.get("response_type").map(String::as_str) != Some("code") {
        return oidc_error_response(&state, OidcError::InvalidRequest);
    }
    let (Some(client_id), Some(redirect_uri)) = (
        params.get("client_id").cloned(),
        params.get("redirect_uri").cloned(),
    ) else {
        return oidc_error_response(&state, OidcError::InvalidRequest);
    };
    let scope = params
        .get("scope")
        .cloned()
        .unwrap_or_else(|| "openid".to_owned());
    let state_param = params.get("state").cloned();
    let wants_html = request
        .header(header::ACCEPT)
        .is_some_and(|v| v.contains("text/html"));

    let pool = dbapi.default_pool().ok();
    let Ok(scoped) = resolve_headers_auth(&auth, request.headers()).await else {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "tenant resolution failed",
        );
    };
    let (client, meta) = match resolve_active_client(
        &state,
        pool.as_deref(),
        scoped.tenant_id(),
        &client_id,
    )
    .await
    {
        Ok(v) => v,
        Err((err, _)) => return oidc_error_response(&state, err),
    };
    if match_registered_redirect_uri(&client.redirect_uris, &redirect_uri).is_none() {
        return oidc_error_response(&state, OidcError::InvalidRequest);
    }
    if let Some(raw_res) = params.get("resource").filter(|s| !s.trim().is_empty())
        && let Err(msg) = validate_resource_uri(
            raw_res,
            &meta.allowed_resources,
            state.config.allow_insecure_upstream,
        )
    {
        return fail(StatusCode::BAD_REQUEST, msg);
    }
    let dpop_jkt = if let Some(raw_jkt) = params.get("dpop_jkt").filter(|s| !s.trim().is_empty()) {
        match validate_dpop_jkt(raw_jkt) {
            Ok(j) => Some(j),
            Err(msg) => return fail(StatusCode::BAD_REQUEST, msg),
        }
    } else {
        None
    };

    let Some((user, _)) = authenticate_request(&auth, &request).await else {
        return authorize_login_required(
            &state,
            &request,
            wants_html,
            &client.client_id,
            &client.name,
        );
    };

    if client.tenant_id != user.tenant_id {
        return oidc_error_response(&state, OidcError::UnauthorizedClient);
    }

    // Security (CRIT-04): never issue authorization codes from GET requests (even with ?approve=1);
    // consent submission must arrive via CSRF-protected POST /oauth2/authorize.
    authorize_consent_required(
        &state,
        &request,
        wants_html,
        &client.client_id,
        &client.name,
        &redirect_uri,
        &scope,
        state_param.as_deref(),
        params.get("resource").map(String::as_str),
        dpop_jkt.as_deref(),
    )
}

fn authorize_login_required(
    state: &VaelspireState,
    request: &Request,
    wants_html: bool,
    client_id: &str,
    client_name: &str,
) -> Response {
    let ui_prefix = normalize_prefix(&state.config.routes.ui_prefix);
    let login_path = if ui_prefix.is_empty() {
        "/ui/login".to_owned()
    } else {
        format!("{ui_prefix}/login")
    };
    if wants_html {
        let current = request.uri().to_string();
        let enc: String = url::form_urlencoded::byte_serialize(current.as_bytes()).collect();
        let loc = format!("{login_path}?next={enc}");
        if let Ok(hv) = HeaderValue::from_str(&loc) {
            return Response::from_http(
                (StatusCode::FOUND, [(header::LOCATION, hv)]).into_response(),
            );
        }
    }
    Response::from_http(
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": "login_required",
                "login_url": login_path,
                "client_id": client_id,
                "client_name": client_name,
            })),
        )
            .into_response(),
    )
}

#[allow(clippy::too_many_arguments)]
fn authorize_consent_required(
    state: &VaelspireState,
    request: &Request,
    wants_html: bool,
    client_id: &str,
    client_name: &str,
    redirect_uri: &str,
    scope: &str,
    state_param: Option<&str>,
    resource: Option<&str>,
    dpop_jkt: Option<&str>,
) -> Response {
    if wants_html {
        let ui_prefix = normalize_prefix(&state.config.routes.ui_prefix);
        let consent_path = if ui_prefix.is_empty() {
            "/ui/consent".to_owned()
        } else {
            format!("{ui_prefix}/consent")
        };
        let q = request.uri().query().unwrap_or("");
        let loc = if q.is_empty() {
            consent_path
        } else {
            format!("{consent_path}?{q}")
        };
        if let Ok(hv) = HeaderValue::from_str(&loc) {
            return Response::from_http(
                (StatusCode::FOUND, [(header::LOCATION, hv)]).into_response(),
            );
        }
    }
    ok_json(json!({
        "consent_required": true,
        "client_id": client_id,
        "client_name": client_name,
        "redirect_uri": redirect_uri,
        "scope": scope,
        "state": state_param,
        "resource": resource,
        "dpop_jkt": dpop_jkt,
    }))
}

#[derive(Deserialize)]
struct AuthorizePostBody {
    client_id: String,
    redirect_uri: String,
    #[serde(default)]
    scope: String,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    code_challenge: Option<String>,
    #[serde(default)]
    code_challenge_method: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    resource: Option<String>,
    #[serde(default)]
    dpop_jkt: Option<String>,
}

fn validate_authorize_bindings(
    body: &AuthorizePostBody,
    allowed_resources: &[String],
    allow_insecure_upstream: bool,
) -> Result<(Option<String>, Option<String>), Response> {
    let bound_resource =
        if let Some(raw_res) = body.resource.as_deref().filter(|s| !s.trim().is_empty()) {
            match validate_resource_uri(raw_res, allowed_resources, allow_insecure_upstream) {
                Ok(r) => Some(r),
                Err(msg) => return Err(fail(StatusCode::BAD_REQUEST, msg)),
            }
        } else {
            None
        };
    let bound_dpop_jkt =
        if let Some(raw_jkt) = body.dpop_jkt.as_deref().filter(|s| !s.trim().is_empty()) {
            match validate_dpop_jkt(raw_jkt) {
                Ok(j) => Some(j),
                Err(msg) => return Err(fail(StatusCode::BAD_REQUEST, msg)),
            }
        } else {
            None
        };
    Ok((bound_resource, bound_dpop_jkt))
}

pub(crate) async fn oidc_authorize_post(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let (_auth, user) = match require_user(&auth, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let body: AuthorizePostBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let pool = dbapi.default_pool().ok();
    let (client, meta) =
        match resolve_active_client(&state, pool.as_deref(), user.tenant_id, &body.client_id).await
        {
            Ok(v) => v,
            Err((err, _)) => return oidc_error_response(&state, err),
        };
    if client.tenant_id != user.tenant_id {
        return oidc_error_response(&state, OidcError::UnauthorizedClient);
    }
    let Some(registered_redirect_uri) =
        match_registered_redirect_uri(&client.redirect_uris, &body.redirect_uri)
    else {
        return oidc_error_response(&state, OidcError::InvalidRequest);
    };
    let (bound_resource, bound_dpop_jkt) = match validate_authorize_bindings(
        &body,
        &meta.allowed_resources,
        state.config.allow_insecure_upstream,
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let email = resolve_user_email(&dbapi, user.id)
        .await
        .unwrap_or_else(|| format!("{}@vaelspire.local", user.id));
    let requested_redirect_uri = body.redirect_uri;
    let is_loopback_alias = registered_redirect_uri != requested_redirect_uri;
    let req = AuthorizeRequest {
        client_id: body.client_id,
        redirect_uri: registered_redirect_uri.clone(),
        scope: if body.scope.trim().is_empty() {
            "openid".to_owned()
        } else {
            body.scope
        },
        nonce: body.nonce,
        code_challenge: body.code_challenge,
        code_challenge_method: body.code_challenge_method,
    };
    let subject = AuthorizeSubject {
        user_id: user.id,
        tenant_id: user.tenant_id,
        email,
    };
    match state
        .oidc
        .create_authorization_code(&req, subject, Timestamp::now_utc())
    {
        Ok(code) => {
            if bound_resource.is_some() || bound_dpop_jkt.is_some() || is_loopback_alias {
                store_auth_code_binding(
                    &state,
                    code.as_str(),
                    bound_resource,
                    bound_dpop_jkt,
                    is_loopback_alias.then(|| requested_redirect_uri.clone()),
                    is_loopback_alias.then_some(registered_redirect_uri),
                );
            }
            let redirect_to = url::Url::parse(&requested_redirect_uri)
                .ok()
                .map(|mut target| {
                    target.query_pairs_mut().append_pair("code", code.as_str());
                    if let Some(st) = body.state.as_deref() {
                        target.query_pairs_mut().append_pair("state", st);
                    }
                    target.to_string()
                });
            Response::from_http(
                (
                    StatusCode::OK,
                    [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
                    Json(json!({
                        "code": code.as_str(),
                        "state": body.state,
                        "redirect_to": redirect_to,
                    })),
                )
                    .into_response(),
            )
        }
        Err(err) => oidc_error_response(&state, err),
    }
}

#[derive(Deserialize)]
struct TokenBody {
    grant_type: String,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
    #[serde(default)]
    client_assertion_type: Option<String>,
    #[serde(default)]
    client_assertion: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    code_verifier: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    resource: Option<String>,
    #[serde(default)]
    device_code: Option<String>,
    #[serde(default)]
    subject_token: Option<String>,
    #[serde(default)]
    subject_token_type: Option<String>,
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn oidc_token(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let headers = request.headers().clone();
    let req_path = request.uri().path().to_owned();
    let basic = parse_basic_auth(
        headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok()),
    );
    let Ok(scoped) = resolve_headers_auth(&auth, &headers).await else {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "tenant resolution failed",
        );
    };
    let dpop_jkt = if let Some(dpop_hdr) = headers
        .get("dpop")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let allowed_htus = endpoint_allowed_htus(&state, &req_path, &headers);
        match verify_dpop_proof(&state, dpop_hdr, "POST", &allowed_htus, None) {
            Ok(jkt) => Some(jkt),
            Err(DpopVerifyError::UseDpopNonce(nonce)) => {
                return dpop_nonce_error_response(&nonce);
            }
            Err(DpopVerifyError::Invalid(msg)) => return fail(StatusCode::BAD_REQUEST, msg),
        }
    } else {
        None
    };

    let Ok(body) = parse_form_or_json::<TokenBody>(request).await else {
        return oidc_error_response(&state, OidcError::InvalidRequest);
    };
    let pool = dbapi.default_pool().ok();

    if body.grant_type == agent_oauth::GRANT_TOKEN_EXCHANGE {
        let Some(p) = pool.as_deref() else {
            return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
        };
        let cid_opt = body
            .client_id
            .or_else(|| basic.as_ref().map(|(id, _)| id.clone()));
        let sec_opt = body
            .client_secret
            .or_else(|| basic.as_ref().map(|(_, sec)| sec.clone()));
        return agent_oauth::exchange_token_rfc8693(
            &state,
            p,
            TokenExchangeInput {
                tenant_id: scoped.tenant_id(),
                client_id: cid_opt.as_deref(),
                client_secret: sec_opt.as_deref(),
                client_assertion_type: body.client_assertion_type.as_deref(),
                client_assertion: body.client_assertion.as_deref(),
                subject_token: body.subject_token.as_deref(),
                subject_token_type: body.subject_token_type.as_deref(),
                requested_scope: body.scope.as_deref(),
                requested_resource: body.resource.as_deref(),
                dpop_jkt,
            },
        )
        .await;
    }

    let body_cid = body
        .client_id
        .or_else(|| basic.as_ref().map(|(id, _)| id.clone()));
    let client_secret = body
        .client_secret
        .or_else(|| basic.as_ref().map(|(_, sec)| sec.clone()));

    let mut private_key_authenticated = false;
    let (client_id, client, client_meta) = if let (Some(atype), Some(assertion)) = (
        body.client_assertion_type
            .as_deref()
            .filter(|s| !s.trim().is_empty()),
        body.client_assertion
            .as_deref()
            .filter(|s| !s.trim().is_empty()),
    ) {
        let token_path = join_route_path(&state.config.routes.oidc_prefix, "/oauth2/token");
        let valid_auds = vec![
            agent_oauth::effective_oidc_issuer(&state.config),
            format!(
                "{}{}",
                state.config.issuer_url.trim_end_matches('/'),
                token_path
            ),
        ];
        match authenticate_private_key_jwt(
            &state,
            pool.as_deref(),
            scoped.tenant_id(),
            atype,
            assertion,
            body_cid.as_deref(),
            &valid_auds,
        )
        .await
        {
            Ok((c, m)) => {
                private_key_authenticated = true;
                (c.client_id.clone(), c, m)
            }
            Err(err) => return oidc_error_response(&state, err),
        }
    } else {
        let Some(cid) = body_cid else {
            return oidc_error_response(&state, OidcError::InvalidClient);
        };
        let (c, m) =
            match resolve_active_client(&state, pool.as_deref(), scoped.tenant_id(), &cid).await {
                Ok(v) => v,
                Err((err, _)) => return oidc_error_response(&state, err),
            };
        if (!m.jwks_json.trim().is_empty() || !m.jwks_uri.trim().is_empty()) && !c.is_confidential()
        {
            state.metrics.record_oidc_token(&body.grant_type, false);
            return oidc_error_response(&state, OidcError::InvalidClient);
        }
        (cid, c, m)
    };

    if body.grant_type == agent_oauth::GRANT_DEVICE_CODE {
        let Some(p) = pool.as_deref() else {
            return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
        };
        let Some(dev_code) = body.device_code.as_deref().filter(|s| !s.trim().is_empty()) else {
            state.metrics.record_oidc_token("device_code", false);
            return oidc_error_response(&state, OidcError::InvalidRequest);
        };
        return agent_oauth::exchange_device_code(
            &state,
            p,
            scoped.tenant_id(),
            &client_id,
            dev_code,
            dpop_jkt,
        )
        .await;
    }

    let now = Timestamp::now_utc();
    if body.grant_type == "client_credentials" && private_key_authenticated {
        if !client.grant_types.contains(&GrantType::ClientCredentials) {
            state.metrics.record_oidc_token("client_credentials", false);
            return oidc_error_response(&state, OidcError::UnauthorizedClient);
        }
        let Ok(raw_scope) = attenuate_scopes(body.scope.as_deref(), &client.allowed_scopes) else {
            state.metrics.record_oidc_token("client_credentials", false);
            return oidc_error_response(&state, OidcError::InvalidScope);
        };
        let bot_policy = if let Some(p) = pool.as_deref() {
            load_bot_policy(p, client_meta.tenant_id).await
        } else {
            crate::bots::BotPolicy::default()
        };
        let Ok((checked_scope, effective_ttl)) =
            enforce_bot_policy_ceilings(&bot_policy, &raw_scope, 3600, true)
        else {
            state.metrics.record_oidc_token("client_credentials", false);
            return fail(
                StatusCode::BAD_REQUEST,
                "invalid_scope: scope is forbidden for bot/agent principals",
            );
        };
        let validated_aud =
            if let Some(raw_res) = body.resource.as_deref().filter(|s| !s.trim().is_empty()) {
                match validate_resource_uri(
                    raw_res,
                    &client_meta.allowed_resources,
                    state.config.allow_insecure_upstream,
                ) {
                    Ok(r) => r,
                    Err(msg) => return fail(StatusCode::BAD_REQUEST, msg),
                }
            } else {
                client_id.clone()
            };
        let is_dpop = dpop_jkt.is_some();
        let Ok((jwt, exp_secs)) = mint_agent_jwt(
            &state,
            MintAgentJwtInput {
                sub: &client_id,
                tenant_id: client_meta.tenant_id,
                email: None,
                aud: validated_aud.clone(),
                scope: checked_scope.clone(),
                client_id: &client_id,
                account_kind: AccountKind::ServiceAccount,
                is_bot: true,
                act: None,
                agent_session_id: None,
                owner_user_id: client_meta.owner_user_id.map(|id| id.to_string()),
                cnf_jkt: dpop_jkt,
                ttl_secs: effective_ttl,
            },
        ) else {
            return fail(StatusCode::INTERNAL_SERVER_ERROR, "token signing failure");
        };
        state.metrics.record_oidc_token("client_credentials", true);
        state.metrics.record_agent_token("private_key_jwt");
        let mut resp_headers = HeaderMap::new();
        resp_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        maybe_insert_dpop_nonce_header(&state, &mut resp_headers, is_dpop);
        return Response::from_http(
            (
                StatusCode::OK,
                resp_headers,
                Json(json!({
                    "access_token": jwt,
                    "token_type": if is_dpop { "DPoP" } else { "Bearer" },
                    "expires_in": exp_secs,
                    "scope": checked_scope,
                    "aud": validated_aud,
                })),
            )
                .into_response(),
        );
    }

    let secret_arg = if private_key_authenticated {
        None
    } else {
        client_secret.as_deref()
    };
    let res = match body.grant_type.as_str() {
        "authorization_code" => {
            let (Some(code), Some(redirect_uri)) =
                (body.code.as_deref(), body.redirect_uri.as_deref())
            else {
                state.metrics.record_oidc_token("authorization_code", false);
                return oidc_error_response(&state, OidcError::InvalidRequest);
            };
            let binding = take_auth_code_binding(&state, code);
            if let Some(ref b) = binding
                && let Some(ref bound_res) = b.resource
                && let Some(req_res) = body.resource.as_deref().filter(|s| !s.trim().is_empty())
                && req_res.trim() != bound_res.trim()
            {
                state.metrics.record_oidc_token("authorization_code", false);
                return fail(
                    StatusCode::BAD_REQUEST,
                    "invalid_target: resource mismatch with authorization request",
                );
            }
            if let Some(ref expected_jkt) = binding.as_ref().and_then(|b| b.dpop_jkt.clone()) {
                let matches = dpop_jkt.as_deref().is_some_and(|actual| {
                    actual.len() == expected_jkt.len()
                        && bool::from(actual.as_bytes().ct_eq(expected_jkt.as_bytes()))
                });
                if !matches {
                    state.metrics.record_oidc_token("authorization_code", false);
                    return fail(
                        StatusCode::BAD_REQUEST,
                        "invalid_dpop_proof: DPoP key does not match authorization dpop_jkt",
                    );
                }
            }
            let oidc_redirect_uri = if let Some(req_red) = binding
                .as_ref()
                .and_then(|b| b.requested_redirect_uri.as_deref())
            {
                if redirect_uri != req_red {
                    state.metrics.record_oidc_token("authorization_code", false);
                    return oidc_error_response(&state, OidcError::InvalidGrant);
                }
                binding
                    .as_ref()
                    .and_then(|b| b.registered_redirect_uri.clone())
                    .unwrap_or_else(|| redirect_uri.to_owned())
            } else {
                redirect_uri.to_owned()
            };
            let exchanged = state.oidc.exchange_authorization_code(
                &client_id,
                secret_arg,
                code,
                &oidc_redirect_uri,
                body.code_verifier.as_deref(),
                now,
            );
            exchanged.map(|tok| {
                let effective_res = binding
                    .and_then(|b| b.resource)
                    .or_else(|| body.resource.clone().filter(|s| !s.trim().is_empty()));
                (tok, effective_res)
            })
        }
        "refresh_token" => {
            let Some(rt) = body.refresh_token.as_deref() else {
                state.metrics.record_oidc_token("refresh_token", false);
                return oidc_error_response(&state, OidcError::InvalidRequest);
            };
            state
                .oidc
                .exchange_refresh_token(&client_id, secret_arg, rt, body.scope.as_deref(), now)
                .map(|tok| (tok, body.resource.clone().filter(|s| !s.trim().is_empty())))
        }
        "client_credentials" => {
            let Some(secret) = secret_arg else {
                state.metrics.record_oidc_token("client_credentials", false);
                return oidc_error_response(&state, OidcError::InvalidClient);
            };
            state
                .oidc
                .exchange_client_credentials(&client_id, secret, body.scope.as_deref(), now)
                .map(|tok| (tok, body.resource.clone().filter(|s| !s.trim().is_empty())))
        }
        _ => Err(OidcError::UnsupportedGrantType),
    };

    match res {
        Ok((tokens, maybe_resource)) => {
            let validated_res = if let Some(raw_res) = maybe_resource {
                match validate_resource_uri(
                    &raw_res,
                    &client_meta.allowed_resources,
                    state.config.allow_insecure_upstream,
                ) {
                    Ok(r) => Some(r),
                    Err(msg) => return fail(StatusCode::BAD_REQUEST, msg),
                }
            } else {
                None
            };

            let bot_policy = if let Some(p) = pool.as_deref() {
                load_bot_policy(p, client_meta.tenant_id).await
            } else {
                crate::bots::BotPolicy::default()
            };
            let is_cc = body.grant_type == "client_credentials";
            let info_opt = state.oidc.userinfo(&tokens.access_token, now).ok();
            let account_kind = if is_cc {
                AccountKind::ServiceAccount
            } else if let (Some(p), Some(info)) = (pool.as_deref(), &info_opt)
                && let Ok(uid) = Id::parse_str(&info.sub)
            {
                load_user_account_meta(p, uid)
                    .await
                    .map_or(AccountKind::Human, |m| m.account_kind)
            } else {
                AccountKind::Human
            };
            let is_bot_context = is_cc
                || account_kind.is_bot_or_service()
                || matches!(client_meta.client_kind.as_str(), "bot" | "agent" | "cimd")
                || dpop_jkt.is_some();

            let (checked_scope, effective_ttl) = match enforce_bot_policy_ceilings(
                &bot_policy,
                &tokens.scope,
                tokens.expires_in,
                is_bot_context,
            ) {
                Ok(v) => v,
                Err(msg) => {
                    state.metrics.record_oidc_token(&body.grant_type, false);
                    return fail(StatusCode::BAD_REQUEST, msg);
                }
            };

            let needs_agent_jwt = validated_res.is_some()
                || dpop_jkt.is_some()
                || (is_bot_context && bot_policy.bot_max_token_ttl_secs > 0);
            if needs_agent_jwt && let Some(info) = info_opt {
                let target_aud = validated_res.clone().unwrap_or_else(|| client_id.clone());
                let act = if is_cc {
                    None
                } else {
                    Some(ActorClaim {
                        sub: format!("agent:{client_id}"),
                        client_id: Some(client_id.clone()),
                        act: None,
                    })
                };
                let is_dpop = dpop_jkt.is_some();
                if let Ok((bound_jwt, exp_secs)) = mint_agent_jwt(
                    &state,
                    MintAgentJwtInput {
                        sub: &info.sub,
                        tenant_id: client_meta.tenant_id,
                        email: info.email.clone(),
                        aud: target_aud.clone(),
                        scope: checked_scope,
                        client_id: &client_id,
                        account_kind,
                        is_bot: is_bot_context,
                        act,
                        agent_session_id: None,
                        owner_user_id: client_meta.owner_user_id.map(|id| id.to_string()),
                        cnf_jkt: dpop_jkt,
                        ttl_secs: effective_ttl,
                    },
                ) {
                    state.metrics.record_oidc_token(&body.grant_type, true);
                    state.metrics.record_agent_token(if is_dpop {
                        "dpop_bound"
                    } else {
                        "resource_bound"
                    });
                    let mut out = serde_json::to_value(&tokens).unwrap_or_else(|_| json!({}));
                    if let Some(obj) = out.as_object_mut() {
                        obj.insert("access_token".to_owned(), json!(bound_jwt));
                        obj.insert(
                            "token_type".to_owned(),
                            json!(if is_dpop { "DPoP" } else { "Bearer" }),
                        );
                        obj.insert("expires_in".to_owned(), json!(exp_secs));
                        obj.insert("aud".to_owned(), json!(target_aud));
                    }
                    let mut resp_headers = HeaderMap::new();
                    resp_headers
                        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                    maybe_insert_dpop_nonce_header(&state, &mut resp_headers, is_dpop);
                    return Response::from_http(
                        (StatusCode::OK, resp_headers, Json(out)).into_response(),
                    );
                }
            }
            state.metrics.record_oidc_token(&body.grant_type, true);
            Response::from_http(
                (
                    StatusCode::OK,
                    [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
                    Json(tokens),
                )
                    .into_response(),
            )
        }
        Err(err) => {
            state.metrics.record_oidc_token(&body.grant_type, false);
            if body.grant_type == "refresh_token" && matches!(err, OidcError::InvalidGrant) {
                state.metrics.record_anomaly(AnomalyKind::RefreshTokenReuse);
                notify_anomaly(
                    state.alerts.as_ref(),
                    AnomalyKind::RefreshTokenReuse,
                    None,
                    None,
                    None,
                    state.config.pii_log_mode,
                    state.config.audit_ip_mode,
                );
                tracing::warn!(client_id = %client_id, "oidc refresh grant denied (possible token reuse)");
            }
            oidc_error_response(&state, err)
        }
    }
}

fn dpop_nonce_challenge_response(state: &VaelspireState, nonce: &str) -> Response {
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(nv) = HeaderValue::from_str(nonce)
        && let Ok(hn) = HeaderName::from_bytes(b"dpop-nonce")
    {
        resp_headers.insert(hn, nv);
    }
    let prm = protected_resource_metadata_url(state);
    if let Ok(wa) = HeaderValue::from_str(&format!(
        "DPoP error=\"use_dpop_nonce\", resource_metadata=\"{prm}\""
    )) {
        resp_headers.insert(header::WWW_AUTHENTICATE, wa);
    }
    Response::from_http(
        (
            StatusCode::UNAUTHORIZED,
            resp_headers,
            Json(json!({
                "error": "use_dpop_nonce",
                "error_description": "DPoP proof requires a fresh server nonce",
            })),
        )
            .into_response(),
    )
}

pub(crate) async fn oidc_userinfo(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Some((auth_scheme, token)) = extract_auth_token(request.headers()) else {
        return oidc_error_response(&state, OidcError::InvalidToken);
    };
    let pool = dbapi.default_pool().ok();
    if auth_scheme == "Bearer"
        && let Ok(info) = state.oidc.userinfo(token, Timestamp::now_utc())
    {
        let token_tenant_id = match info.tenant_id.as_deref().map(Id::parse_str) {
            Some(Ok(tid)) => tid,
            Some(Err(_)) => return oidc_error_response(&state, OidcError::InvalidToken),
            None => match resolve_request_auth(&auth, &request).await {
                Ok(scoped) => scoped.tenant_id(),
                Err(_) => return oidc_error_response(&state, OidcError::ServerError),
            },
        };
        let mut payload = serde_json::to_value(&info).unwrap_or_else(|_| json!({}));
        if let Some(p) = pool.as_deref()
            && let Ok(user_id) = Id::parse_str(&info.sub)
            && let Some(obj) = payload.as_object_mut()
        {
            if let Ok(access) = resolve_effective_access(p, token_tenant_id, user_id, None).await {
                obj.insert("roles".to_owned(), json!(access.roles));
                obj.insert("groups".to_owned(), json!(access.groups));
                obj.insert("permissions".to_owned(), json!(access.permissions));
            }
            let acct = load_user_account_meta(p, user_id)
                .await
                .map_or(AccountKind::Human, |m| m.account_kind);
            obj.insert("account_kind".to_owned(), json!(acct.as_str()));
            obj.insert("is_bot".to_owned(), json!(acct.is_bot_or_service()));
        }
        return Response::from_http(
            (
                StatusCode::OK,
                [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
                Json(payload),
            )
                .into_response(),
        );
    }

    match verify_agent_jwt_active(&state, pool.as_deref(), token).await {
        Ok(claims) => {
            let allowed_htus =
                endpoint_allowed_htus(&state, request.uri().path(), request.headers());
            match verify_agent_request_dpop(
                &state,
                request.headers(),
                request.method().as_str(),
                &allowed_htus,
                auth_scheme,
                token,
                &claims,
            ) {
                Ok(_) => {}
                Err(DpopVerifyError::UseDpopNonce(nonce)) => {
                    return dpop_nonce_challenge_response(&state, &nonce);
                }
                Err(DpopVerifyError::Invalid(_)) => {
                    return oidc_error_response(&state, OidcError::InvalidToken);
                }
            }
            let token_tenant_id = claims
                .tenant_id
                .as_deref()
                .and_then(|s| Id::parse_str(s).ok())
                .unwrap_or(Id::nil());
            let mut payload = json!(claims);
            if let Some(p) = pool.as_deref()
                && let Ok(user_id) = Id::parse_str(&claims.sub)
                && let Ok(access) =
                    resolve_effective_access(p, token_tenant_id, user_id, None).await
                && let Some(obj) = payload.as_object_mut()
            {
                obj.insert("roles".to_owned(), json!(access.roles));
                obj.insert("groups".to_owned(), json!(access.groups));
                obj.insert("permissions".to_owned(), json!(access.permissions));
            }
            Response::from_http(
                (
                    StatusCode::OK,
                    [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
                    Json(payload),
                )
                    .into_response(),
            )
        }
        Err(err) => oidc_error_response(&state, err),
    }
}

#[derive(Deserialize)]
struct TokenParamBody {
    token: String,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
    #[serde(default)]
    client_assertion_type: Option<String>,
    #[serde(default)]
    client_assertion: Option<String>,
}

async fn authenticate_token_endpoint_client(
    state: &VaelspireState,
    pool: Option<&dyn Pool>,
    tenant_id: Id,
    endpoint_path: &str,
    basic: Option<(String, String)>,
    body: &TokenParamBody,
) -> Result<(), OidcError> {
    if let (Some(atype), Some(assertion)) = (
        body.client_assertion_type
            .as_deref()
            .filter(|s| !s.trim().is_empty()),
        body.client_assertion
            .as_deref()
            .filter(|s| !s.trim().is_empty()),
    ) {
        let valid_auds = vec![
            agent_oauth::effective_oidc_issuer(&state.config),
            format!(
                "{}{}",
                state.config.issuer_url.trim_end_matches('/'),
                endpoint_path
            ),
        ];
        return authenticate_private_key_jwt(
            state,
            pool,
            tenant_id,
            atype,
            assertion,
            body.client_id.as_deref(),
            &valid_auds,
        )
        .await
        .map(|_| ());
    }
    let (cid, csecret) = match basic {
        Some((id, sec)) => (id, Some(sec)),
        None => (
            body.client_id.clone().ok_or(OidcError::InvalidClient)?,
            body.client_secret.clone(),
        ),
    };
    let client = state.oidc.authenticate_client(&cid, csecret.as_deref())?;
    if let Some(p) = pool
        && let Some(meta) = load_client_meta(p, &client.client_id).await
        && (!meta.jwks_json.trim().is_empty() || !meta.jwks_uri.trim().is_empty())
        && !client.is_confidential()
    {
        return Err(OidcError::InvalidClient);
    }
    Ok(())
}

pub(crate) async fn oidc_introspect(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let req_path = request.uri().path().to_owned();
    let basic = parse_basic_auth(request.header(header::AUTHORIZATION));
    let Ok(scoped) = resolve_headers_auth(&auth, request.headers()).await else {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "tenant resolution failed",
        );
    };
    let Ok(body) = parse_form_or_json::<TokenParamBody>(request).await else {
        return oidc_error_response(&state, OidcError::InvalidRequest);
    };
    let pool = dbapi.default_pool().ok();
    if let Err(err) = authenticate_token_endpoint_client(
        &state,
        pool.as_deref(),
        scoped.tenant_id(),
        &req_path,
        basic,
        &body,
    )
    .await
    {
        return oidc_error_response(&state, err);
    }
    match state.oidc.introspect(&body.token, Timestamp::now_utc()) {
        Ok(resp) if resp.active => Response::from_http(
            (
                StatusCode::OK,
                [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
                Json(resp),
            )
                .into_response(),
        ),
        Ok(_) | Err(_) => {
            if let Ok(claims) = verify_agent_jwt_active(&state, pool.as_deref(), &body.token).await
            {
                return Response::from_http(
                    (
                        StatusCode::OK,
                        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
                        Json(json!({
                            "active": true,
                            "sub": claims.sub,
                            "client_id": claims.client_id,
                            "scope": claims.scope,
                            "aud": claims.aud,
                            "exp": claims.exp,
                            "iat": claims.iat,
                            "jti": claims.jti,
                            "tenant_id": claims.tenant_id,
                            "account_kind": claims.account_kind,
                            "is_bot": claims.is_bot,
                            "act": claims.act,
                            "agent_session_id": claims.agent_session_id,
                            "cnf": claims.cnf,
                        })),
                    )
                        .into_response(),
                );
            }
            ok_json(json!({ "active": false }))
        }
    }
}

pub(crate) async fn oidc_revoke(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let req_path = request.uri().path().to_owned();
    let basic = parse_basic_auth(request.header(header::AUTHORIZATION));
    let Ok(scoped) = resolve_headers_auth(&auth, request.headers()).await else {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "tenant resolution failed",
        );
    };
    let Ok(body) = parse_form_or_json::<TokenParamBody>(request).await else {
        return oidc_error_response(&state, OidcError::InvalidRequest);
    };
    let pool = dbapi.default_pool().ok();
    if let Err(err) = authenticate_token_endpoint_client(
        &state,
        pool.as_deref(),
        scoped.tenant_id(),
        &req_path,
        basic,
        &body,
    )
    .await
    {
        return oidc_error_response(&state, err);
    }
    let now_unix = Timestamp::now_utc().unix_timestamp();
    let issuer = agent_oauth::effective_oidc_issuer(&state.config);
    if let Ok(claims) = state
        .agent_signing_key
        .verify_jwt(&body.token, &issuer, now_unix)
    {
        let tok_tid = claims
            .tenant_id
            .as_deref()
            .and_then(|s| Id::parse_str(s).ok())
            .unwrap_or_else(|| scoped.tenant_id());
        if let Some(jti) = claims.jti {
            revoke_agent_jti_persisted(&state, pool.as_deref(), tok_tid, &jti, claims.exp).await;
        }
        return ok_json(json!({ "revoked": true }));
    }
    match state.oidc.revoke(&body.token, Timestamp::now_utc()) {
        Ok(()) => ok_json(json!({ "revoked": true })),
        Err(err) => oidc_error_response(&state, err),
    }
}

pub(crate) async fn saml_metadata(state: Inject<VaelspireState>) -> Response {
    let sso_url = format!(
        "{}{}",
        state.config.issuer_url.trim_end_matches('/'),
        join_route_path(&state.config.routes.api_prefix, "/saml/sso")
    );
    let xml = crate::saml::render_saml_metadata_for_key(
        &state.config.issuer_url,
        &sso_url,
        &state.saml_signing_key,
    );
    Response::from_http(
        (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/samlmetadata+xml; charset=utf-8"),
            )],
            xml,
        )
            .into_response(),
    )
}

pub(crate) async fn admin_list_oidc_clients(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let pool = dbapi.default_pool().ok();
    let (auth, _) = match require_admin(&auth, pool.as_deref(), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let metas = if let Some(p) = pool.as_deref() {
        load_client_meta_for_tenant(p, auth.tenant_id()).await
    } else {
        std::collections::BTreeMap::new()
    };
    match state.oidc.list_clients() {
        Ok(clients) => {
            let summaries: Vec<serde_json::Value> = clients
                .into_iter()
                .filter(|c| c.tenant_id == auth.tenant_id())
                .map(|c| {
                    let meta = metas
                        .get(&c.client_id)
                        .cloned()
                        .unwrap_or_else(|| OidcClientMeta::default_for(&c.client_id, c.tenant_id));
                    json!({
                        "client_id": c.client_id,
                        "name": c.name,
                        "confidential": c.is_confidential(),
                        "redirect_uris": c.redirect_uris,
                        "allowed_scopes": c.allowed_scopes,
                        "grant_types": c.grant_types,
                        "require_pkce": c.require_pkce,
                        "owner_user_id": meta.owner_user_id.map(|id| id.to_string()),
                        "client_kind": meta.client_kind,
                        "suspended": meta.suspended,
                        "suspended_reason": meta.suspended_reason,
                        "allowed_resources": meta.allowed_resources,
                        "allow_token_exchange": meta.allow_token_exchange,
                        "allow_device_flow": meta.allow_device_flow,
                        "max_session_grant_secs": meta.max_session_grant_secs,
                        "dcr_registered": meta.dcr_registered,
                        "dcr_expires_at": meta.dcr_expires_at,
                        "has_jwks": !meta.jwks_json.trim().is_empty() || !meta.jwks_uri.trim().is_empty(),
                    })
                })
                .collect();
            ok_json(json!({ "clients": summaries }))
        }
        Err(err) => oidc_error_response(&state, err),
    }
}

#[derive(Deserialize)]
#[allow(clippy::struct_excessive_bools)]
struct CreateOidcClientBody {
    client_id: String,
    name: String,
    #[serde(default = "default_true")]
    confidential: bool,
    redirect_uris: Vec<String>,
    #[serde(default = "default_client_scopes")]
    allowed_scopes: Vec<String>,
    #[serde(default = "default_grant_types")]
    grant_types: Vec<GrantType>,
    #[serde(default = "default_true")]
    require_pkce: bool,
    #[serde(default)]
    owner_user_id: Option<String>,
    #[serde(default = "default_client_kind")]
    client_kind: String,
    #[serde(default)]
    allowed_resources: Vec<String>,
    #[serde(default)]
    allow_token_exchange: bool,
    #[serde(default)]
    allow_device_flow: bool,
    #[serde(default)]
    max_session_grant_secs: Option<i64>,
    #[serde(default)]
    jwks: Option<serde_json::Value>,
    #[serde(default)]
    jwks_uri: Option<String>,
}

fn default_client_kind() -> String {
    "app".to_owned()
}

const fn default_true() -> bool {
    true
}

fn default_client_scopes() -> Vec<String> {
    vec![
        "openid".to_owned(),
        "email".to_owned(),
        "profile".to_owned(),
        "offline_access".to_owned(),
    ]
}

fn default_grant_types() -> Vec<GrantType> {
    vec![
        GrantType::AuthorizationCode,
        GrantType::RefreshToken,
        GrantType::ClientCredentials,
    ]
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn admin_create_oidc_client(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let pool = dbapi.default_pool().ok();
    let (auth, _) = match require_admin(&auth, pool.as_deref(), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let body: CreateOidcClientBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let kind_norm = match body.client_kind.trim().to_ascii_lowercase().as_str() {
        "app" | "" => "app".to_owned(),
        "bot" => "bot".to_owned(),
        "agent" => "agent".to_owned(),
        _ => {
            return fail(
                StatusCode::BAD_REQUEST,
                "client_kind must be 'app', 'bot', or 'agent'",
            );
        }
    };
    let owner_uid = if let Some(raw_owner) = body
        .owner_user_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        let Ok(uid) = Id::parse_str(raw_owner.trim()) else {
            return fail(StatusCode::BAD_REQUEST, "invalid owner_user_id");
        };
        if let Some(p) = pool.as_deref() {
            let Ok(Some(owner)) = vaelx_laravel_auth::VaelUserModel::find_by_id(p, uid).await
            else {
                return fail(StatusCode::BAD_REQUEST, "owner_user_id not found");
            };
            if owner.tenant_id != auth.tenant_id() {
                return fail(
                    StatusCode::BAD_REQUEST,
                    "owner_user_id belongs to another tenant",
                );
            }
        }
        Some(uid)
    } else {
        None
    };

    if let Some(p) = pool.as_deref() {
        let bot_policy = load_bot_policy(p, auth.tenant_id()).await;
        if bot_policy.require_client_owner
            && matches!(kind_norm.as_str(), "bot" | "agent")
            && owner_uid.is_none()
        {
            return fail(
                StatusCode::BAD_REQUEST,
                "require_client_owner policy requires owner_user_id for bot/agent clients",
            );
        }
    }

    for r in &body.allowed_resources {
        if let Err(msg) = validate_resource_uri(r, &[], state.config.allow_insecure_upstream) {
            return fail(StatusCode::BAD_REQUEST, msg);
        }
    }
    let auth_method_hint = if body.confidential {
        "client_secret_basic"
    } else if body.jwks.is_some()
        || body
            .jwks_uri
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
    {
        "private_key_jwt"
    } else {
        "none"
    };
    let (jwks_json, jwks_uri) = match parse_client_jwks_fields(
        &state,
        auth_method_hint,
        body.jwks.as_ref(),
        body.jwks_uri.as_deref(),
    )
    .await
    {
        Ok(v) => v,
        Err(msg) => return fail(StatusCode::BAD_REQUEST, msg),
    };

    let input = RegisterClientInput {
        client_id: body.client_id,
        name: body.name,
        tenant_id: auth.tenant_id(),
        redirect_uris: body.redirect_uris,
        allowed_scopes: body.allowed_scopes,
        grant_types: body.grant_types,
        confidential: body.confidential,
    };
    match state.oidc.register_client(input) {
        Ok(mut reg) => {
            let require_pkce = body.require_pkce || !reg.client.is_confidential();
            if reg.client.require_pkce != require_pkce {
                reg.client.require_pkce = require_pkce;
                if state.oidc.restore_client(reg.client.clone()).is_err() {
                    let _ = state.oidc.delete_client(&reg.client.client_id);
                    return fail(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "failed to update client PKCE policy",
                    );
                }
            }
            let mut meta = OidcClientMeta::default_for(&reg.client.client_id, auth.tenant_id());
            meta.owner_user_id = owner_uid;
            meta.client_kind = kind_norm;
            meta.allowed_resources = body.allowed_resources;
            meta.allow_token_exchange = body.allow_token_exchange;
            meta.allow_device_flow = body.allow_device_flow;
            meta.jwks_json = jwks_json;
            meta.jwks_uri = jwks_uri;
            if let Some(max_ttl) = body.max_session_grant_secs {
                meta.max_session_grant_secs = max_ttl.clamp(60, 86_400 * 30);
            }

            if let Some(p) = pool.as_deref()
                && (persist_oidc_client(p, &reg.client).await.is_err()
                    || save_client_meta(p, &meta).await.is_err())
            {
                let _ = state.oidc.delete_client(&reg.client.client_id);
                return fail(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "failed to persist OIDC client",
                );
            }
            created_json(json!({
                "client_id": reg.client.client_id,
                "name": reg.client.name,
                "confidential": reg.client.is_confidential(),
                "require_pkce": reg.client.require_pkce,
                "redirect_uris": reg.client.redirect_uris,
                "allowed_scopes": reg.client.allowed_scopes,
                "client_secret": reg.client_secret.as_deref(),
                "owner_user_id": meta.owner_user_id.map(|id| id.to_string()),
                "client_kind": meta.client_kind,
                "suspended": meta.suspended,
                "allowed_resources": meta.allowed_resources,
                "allow_token_exchange": meta.allow_token_exchange,
                "allow_device_flow": meta.allow_device_flow,
                "max_session_grant_secs": meta.max_session_grant_secs,
                "has_jwks": !meta.jwks_json.is_empty() || !meta.jwks_uri.is_empty(),
            }))
        }
        Err(err) => oidc_error_response(&state, err),
    }
}

#[derive(Deserialize)]
struct UpdateClientLifecycleBody {
    #[serde(default)]
    suspended: Option<bool>,
    #[serde(default)]
    suspended_reason: Option<String>,
    #[serde(default)]
    owner_user_id: Option<String>,
    #[serde(default)]
    client_kind: Option<String>,
    #[serde(default)]
    allowed_resources: Option<Vec<String>>,
    #[serde(default)]
    allow_token_exchange: Option<bool>,
    #[serde(default)]
    allow_device_flow: Option<bool>,
    #[serde(default)]
    max_session_grant_secs: Option<i64>,
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn admin_update_oidc_client_lifecycle(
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
    let Some(client_id) = request.route("client_id").map(ToOwned::to_owned) else {
        return fail(StatusCode::BAD_REQUEST, "missing client_id");
    };
    let Ok(existing) = state.oidc.get_client(&client_id) else {
        return fail(StatusCode::NOT_FOUND, "OIDC client not found");
    };
    if existing.tenant_id != auth.tenant_id() {
        return fail(StatusCode::NOT_FOUND, "OIDC client not found");
    }
    let body: UpdateClientLifecycleBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let mut meta = load_client_meta(&*pool, &client_id)
        .await
        .unwrap_or_else(|| OidcClientMeta::default_for(&client_id, auth.tenant_id()));

    if let Some(s) = body.suspended {
        meta.suspended = s;
        if !s && body.suspended_reason.is_none() {
            meta.suspended_reason.clear();
        }
    }
    if let Some(reason) = body.suspended_reason {
        reason.trim().clone_into(&mut meta.suspended_reason);
    }
    if let Some(raw_owner) = body.owner_user_id {
        if raw_owner.trim().is_empty() {
            meta.owner_user_id = None;
        } else if let Ok(uid) = Id::parse_str(raw_owner.trim()) {
            meta.owner_user_id = Some(uid);
        } else {
            return fail(StatusCode::BAD_REQUEST, "invalid owner_user_id");
        }
    }
    if let Some(k) = body.client_kind {
        let norm = k.trim().to_ascii_lowercase();
        if !matches!(norm.as_str(), "app" | "bot" | "agent") {
            return fail(
                StatusCode::BAD_REQUEST,
                "client_kind must be 'app', 'bot', or 'agent'",
            );
        }
        meta.client_kind = norm;
    }
    if let Some(res) = body.allowed_resources {
        for r in &res {
            if let Err(msg) = validate_resource_uri(r, &[], state.config.allow_insecure_upstream) {
                return fail(StatusCode::BAD_REQUEST, msg);
            }
        }
        meta.allowed_resources = res;
    }
    if let Some(v) = body.allow_token_exchange {
        meta.allow_token_exchange = v;
    }
    if let Some(v) = body.allow_device_flow {
        meta.allow_device_flow = v;
    }
    if let Some(v) = body.max_session_grant_secs {
        meta.max_session_grant_secs = v.clamp(60, 86_400 * 30);
    }

    if save_client_meta(&*pool, &meta).await.is_err() {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to update OIDC client lifecycle",
        );
    }
    if meta.suspended
        && let (Ok(now_p), Ok(tid_p), Ok(cid_p)) = (
            text_param(&Timestamp::now_utc().to_string()),
            id_param(auth.tenant_id()),
            text_param(&client_id),
        )
    {
        let _ = exec(
            &*pool,
            "UPDATE vs_agent_session_grant SET revoked_at = ? \
             WHERE tenant_id = ? AND client_id = ? AND revoked_at IS NULL",
            &[now_p, tid_p, cid_p],
        )
        .await;
    }

    ok_json(json!({
        "client_id": meta.client_id,
        "owner_user_id": meta.owner_user_id.map(|id| id.to_string()),
        "client_kind": meta.client_kind,
        "suspended": meta.suspended,
        "suspended_reason": meta.suspended_reason,
        "allowed_resources": meta.allowed_resources,
        "allow_token_exchange": meta.allow_token_exchange,
        "allow_device_flow": meta.allow_device_flow,
        "max_session_grant_secs": meta.max_session_grant_secs,
    }))
}

pub(crate) async fn admin_delete_oidc_client(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let pool = dbapi.default_pool().ok();
    let (auth, _) = match require_admin(&auth, pool.as_deref(), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(client_id) = request.route("client_id") else {
        return fail(StatusCode::BAD_REQUEST, "missing client_id");
    };
    let Ok(existing) = state.oidc.get_client(client_id) else {
        return fail(StatusCode::NOT_FOUND, "OIDC client not found");
    };
    if existing.tenant_id != auth.tenant_id() {
        return fail(StatusCode::NOT_FOUND, "OIDC client not found");
    }
    let removed = state.oidc.delete_client(client_id).unwrap_or(false);
    if let Ok(pool) = dbapi.default_pool()
        && let (Ok(cid), Ok(tid)) = (text_param(client_id), id_param(auth.tenant_id()))
        && exec(
            &*pool,
            "DELETE FROM vs_oidc_client WHERE client_id = ? AND tenant_id = ?",
            &[cid, tid],
        )
        .await
        .is_err()
    {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to delete OIDC client",
        );
    }
    if removed {
        no_content()
    } else {
        fail(StatusCode::NOT_FOUND, "OIDC client not found")
    }
}

fn oidc_error_response(_state: &VaelspireState, err: OidcError) -> Response {
    let (status, code) = match err {
        OidcError::InvalidRequest => (StatusCode::BAD_REQUEST, "invalid_request"),
        OidcError::InvalidClient => (StatusCode::UNAUTHORIZED, "invalid_client"),
        OidcError::UnauthorizedClient => (StatusCode::UNAUTHORIZED, "unauthorized_client"),
        OidcError::InvalidGrant => (StatusCode::BAD_REQUEST, "invalid_grant"),
        OidcError::InvalidScope => (StatusCode::BAD_REQUEST, "invalid_scope"),
        OidcError::InvalidToken => (StatusCode::UNAUTHORIZED, "invalid_token"),
        OidcError::UnsupportedGrantType => (StatusCode::BAD_REQUEST, "unsupported_grant_type"),
        OidcError::ServerError => (StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
    };
    fail(status, code)
}
