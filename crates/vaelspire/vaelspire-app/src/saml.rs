//! SAML 2.0 Identity Provider metadata, SP allowlist (`vs_saml_sp`), and signed
//! `<samlp:Response>` builder/verifier (`Ed25519` + `roxmltree` DOM + replay guard).

use std::fmt::Write as _;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use laravel::axum::Json;
use laravel::axum::http::{HeaderValue, StatusCode, header};
use laravel::axum::response::IntoResponse as _;
use laravel::container::Inject;
use laravel::http::{Request, Response};
use p384::ecdsa::{
    Signature as P384Signature, SigningKey as P384SigningKey, VerifyingKey as P384VerifyingKey,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256, Sha384};
use subtle::ConstantTimeEq as _;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use vaelx_auth_core::{Id, Timestamp};
use vaelx_laravel_auth::VaelAuth;
use vaelx_laravel_dbapi::DbapiManager;

use crate::ext_store::{decode_id_cell, exec, fetch_all, id_param, text_param};
use crate::http_util::{
    authenticate_request, created_json, fail, no_content, ok_json, parse_json_body, query_params,
    require_admin, resolve_user_email,
};
use crate::rbac::resolve_effective_access;
use crate::state::VaelspireState;

const NS_SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const NS_DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const ALG_EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ALG_ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const ALG_ED25519: &str = "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519";
const ALG_ECDSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";
const ALG_SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const ALG_SHA384: &str = "http://www.w3.org/2001/04/xmlenc#sha384";
const SAML_CLOCK_SKEW_SECS: i64 = 60;

/// Signing algorithm for SAML 2.0 assertions and metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SamlSigningAlg {
    /// ECDSA over NIST P-384 with SHA-384 (`ecdsa-sha384`, default).
    #[default]
    EcdsaP384,
    /// `Ed25519` (`eddsa-ed25519`).
    Ed25519,
}

impl SamlSigningAlg {
    /// Short identifier for configuration diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EcdsaP384 => "ecdsa-p384",
            Self::Ed25519 => "ed25519",
        }
    }
}

/// Active SAML 2.0 signing key (`ECDSA P-384` or `Ed25519`).
#[derive(Clone)]
pub enum SamlSigningKey {
    /// ECDSA P-384 signing key.
    EcdsaP384(P384SigningKey),
    /// `Ed25519` signing key.
    Ed25519(SigningKey),
}

impl std::fmt::Debug for SamlSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EcdsaP384(_) => f.write_str("SamlSigningKey::EcdsaP384([REDACTED])"),
            Self::Ed25519(_) => f.write_str("SamlSigningKey::Ed25519([REDACTED])"),
        }
    }
}

/// Public verifying key matching [`SamlSigningKey`].
#[derive(Debug, Clone)]
pub enum SamlVerifyingKey {
    /// ECDSA P-384 public key.
    EcdsaP384(P384VerifyingKey),
    /// `Ed25519` public key.
    Ed25519(VerifyingKey),
}

impl SamlSigningKey {
    /// Extracts the matching public [`SamlVerifyingKey`].
    #[must_use]
    pub fn verifying_key(&self) -> SamlVerifyingKey {
        match self {
            Self::EcdsaP384(sk) => SamlVerifyingKey::EcdsaP384(*sk.verifying_key()),
            Self::Ed25519(sk) => SamlVerifyingKey::Ed25519(sk.verifying_key()),
        }
    }

    /// Returns Base64-encoded public key bytes (`97`-byte SEC1 uncompressed P-384 or `32`-byte Ed25519).
    #[must_use]
    pub fn public_key_b64(&self) -> String {
        match self {
            Self::EcdsaP384(sk) => B64.encode(sk.verifying_key().to_sec1_point(false).as_bytes()),
            Self::Ed25519(sk) => B64.encode(sk.verifying_key().to_bytes()),
        }
    }

    /// Returns the prefixed `<ds:KeyName>` value advertised in SAML metadata.
    #[must_use]
    pub fn metadata_key_name(&self) -> String {
        match self {
            Self::EcdsaP384(_) => format!("vaelspire-ecdsa-p384:{}", self.public_key_b64()),
            Self::Ed25519(_) => format!("vaelspire-ed25519:{}", self.public_key_b64()),
        }
    }
}

/// Registered SAML 2.0 Service Provider entry allowed for `/saml/sso`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SamlServiceProvider {
    /// `UUIDv7` identifier.
    pub id: String,
    /// Expected `<saml:Audience>` entity ID.
    pub audience: String,
    /// Pinned Assertion Consumer Service URL (`https://...`).
    pub acs_url: String,
    /// Human-readable SP name.
    pub name: String,
}

/// Signed SAML 2.0 assertion envelope returned by [`build_signed_saml_response`].
#[derive(Debug, Clone)]
pub struct SignedSamlResponse {
    /// Generated `Response` XML identifier.
    pub response_id: String,
    /// Generated `Assertion` XML identifier.
    pub assertion_id: String,
    /// Full XML `<samlp:Response>` document.
    pub xml: String,
    /// Standard Base64-encoded `SAMLResponse` HTTP-POST form payload.
    pub saml_response_b64: String,
    /// Base64-encoded `Ed25519` signature over `<ds:SignedInfo>`.
    pub signature_b64: String,
    /// Base64-encoded 32-byte `Ed25519` verifying public key.
    pub public_key_b64: String,
}

/// Derives the server's `Ed25519` SAML signing key deterministically from `digest_key`.
#[must_use]
pub fn derive_saml_signing_key(digest_key: &[u8; 32]) -> SigningKey {
    let mut hasher = Sha256::new();
    hasher.update(b"vaelspire-saml-ed25519-v1:");
    hasher.update(digest_key);
    let seed: [u8; 32] = hasher.finalize().into();
    SigningKey::from_bytes(&seed)
}

/// Derives the server's `ECDSA P-384` SAML signing key deterministically from `digest_key`.
///
/// # Panics
/// Never panics in practice: fallback scalar `0x01..01` is non-zero and below the NIST P-384 curve order.
#[must_use]
pub fn derive_saml_p384_signing_key(digest_key: &[u8; 32]) -> P384SigningKey {
    for ctr in 0_u32..1024 {
        let mut hasher = Sha384::new();
        hasher.update(b"vaelspire-saml-p384-v1:");
        hasher.update(digest_key);
        hasher.update(ctr.to_be_bytes());
        let candidate = hasher.finalize();
        if let Ok(sk) = P384SigningKey::from_slice(&candidate) {
            return sk;
        }
    }
    P384SigningKey::from_slice(&[1_u8; 48]).expect("non-zero 48-byte scalar is valid P-384 key")
}

/// Derives a [`SamlSigningKey`] for the requested [`SamlSigningAlg`].
#[must_use]
pub fn derive_saml_key_for_alg(digest_key: &[u8; 32], alg: SamlSigningAlg) -> SamlSigningKey {
    match alg {
        SamlSigningAlg::EcdsaP384 => {
            SamlSigningKey::EcdsaP384(derive_saml_p384_signing_key(digest_key))
        }
        SamlSigningAlg::Ed25519 => SamlSigningKey::Ed25519(derive_saml_signing_key(digest_key)),
    }
}

/// Escapes special XML characters safely.
#[must_use]
pub fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Renders SAML 2.0 `IDPSSODescriptor` XML metadata for an `Ed25519` public key.
#[must_use]
pub fn render_saml_metadata(issuer: &str, sso_url: &str, public_key_b64: &str) -> String {
    render_saml_metadata_named(
        issuer,
        sso_url,
        &format!("vaelspire-ed25519:{public_key_b64}"),
    )
}

/// Renders SAML 2.0 `IDPSSODescriptor` XML metadata for any [`SamlSigningKey`].
#[must_use]
pub fn render_saml_metadata_for_key(issuer: &str, sso_url: &str, key: &SamlSigningKey) -> String {
    render_saml_metadata_named(issuer, sso_url, &key.metadata_key_name())
}

fn render_saml_metadata_named(issuer: &str, sso_url: &str, key_name: &str) -> String {
    let issuer_esc = xml_escape(issuer);
    let sso_esc = xml_escape(sso_url);
    let key_esc = xml_escape(key_name);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{issuer_esc}">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="{NS_DS}">
        <ds:KeyName>{key_esc}</ds:KeyName>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{sso_esc}"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>"#
    )
}

/// Builds a signed SAML 2.0 `<samlp:Response>` containing user identity, RBAC attributes,
/// and an `Ed25519` `<ds:Signature>`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_signed_saml_response(
    signing_key: &SigningKey,
    issuer: &str,
    acs_url: &str,
    audience: &str,
    user_id: Id,
    email: &str,
    roles: &[String],
    groups: &[String],
    now: Timestamp,
) -> SignedSamlResponse {
    build_signed_saml_response_with_key(
        &SamlSigningKey::Ed25519(signing_key.clone()),
        issuer,
        acs_url,
        audience,
        user_id,
        email,
        roles,
        groups,
        now,
    )
}

/// Builds a signed SAML 2.0 `<samlp:Response>` using [`SamlSigningKey`] (`ECDSA P-384` or `Ed25519`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_signed_saml_response_with_key(
    signing_key: &SamlSigningKey,
    issuer: &str,
    acs_url: &str,
    audience: &str,
    user_id: Id,
    email: &str,
    roles: &[String],
    groups: &[String],
    now: Timestamp,
) -> SignedSamlResponse {
    let response_id = format!("_resp_{}", Id::now_v7());
    let assertion_id = format!("_asrt_{}", Id::now_v7());
    let issue_instant = now
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());
    let not_on_or_after = (now + time::Duration::minutes(5))
        .format(&Rfc3339)
        .unwrap_or_else(|_| issue_instant.clone());

    let mut attrs = String::new();
    attrs.push_str(&saml_attr("email", &[email.to_owned()]));
    attrs.push_str(&saml_attr("user_id", &[user_id.to_string()]));
    if !roles.is_empty() {
        attrs.push_str(&saml_attr("roles", roles));
    }
    if !groups.is_empty() {
        attrs.push_str(&saml_attr("groups", groups));
    }

    let issuer_esc = xml_escape(issuer);
    let acs_esc = xml_escape(acs_url);
    let aud_esc = xml_escape(audience);
    let email_esc = xml_escape(email);

    let assertion_core = format!(
        r#"<saml:Assertion xmlns:saml="{NS_SAML}" ID="{assertion_id}" Version="2.0" IssueInstant="{issue_instant}">
    <saml:Issuer>{issuer_esc}</saml:Issuer>
    <saml:Subject>
      <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{email_esc}</saml:NameID>
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <saml:SubjectConfirmationData NotOnOrAfter="{not_on_or_after}" Recipient="{acs_esc}"/>
      </saml:SubjectConfirmation>
    </saml:Subject>
    <saml:Conditions NotBefore="{issue_instant}" NotOnOrAfter="{not_on_or_after}">
      <saml:AudienceRestriction><saml:Audience>{aud_esc}</saml:Audience></saml:AudienceRestriction>
    </saml:Conditions>
    <saml:AuthnStatement AuthnInstant="{issue_instant}">
      <saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext>
    </saml:AuthnStatement>
    <saml:AttributeStatement>{attrs}</saml:AttributeStatement>
  </saml:Assertion>"#
    );

    let (sig_method_uri, digest_method_uri, assertion_digest) = match signing_key {
        SamlSigningKey::EcdsaP384(_) => (
            ALG_ECDSA_SHA384,
            ALG_SHA384,
            B64.encode(Sha384::digest(assertion_core.as_bytes())),
        ),
        SamlSigningKey::Ed25519(_) => (
            ALG_ED25519,
            ALG_SHA256,
            B64.encode(Sha256::digest(assertion_core.as_bytes())),
        ),
    };
    let signed_info = format!(
        r##"<ds:SignedInfo xmlns:ds="{NS_DS}">
      <ds:CanonicalizationMethod Algorithm="{ALG_EXC_C14N}"/>
      <ds:SignatureMethod Algorithm="{sig_method_uri}"/>
      <ds:Reference URI="#{assertion_id}">
        <ds:Transforms>
          <ds:Transform Algorithm="{ALG_ENVELOPED}"/>
          <ds:Transform Algorithm="{ALG_EXC_C14N}"/>
        </ds:Transforms>
        <ds:DigestMethod Algorithm="{digest_method_uri}"/>
        <ds:DigestValue>{assertion_digest}</ds:DigestValue>
      </ds:Reference>
    </ds:SignedInfo>"##
    );

    let signature_b64 = match signing_key {
        SamlSigningKey::EcdsaP384(sk) => {
            let sig: P384Signature =
                p384::ecdsa::signature::Signer::sign(sk, signed_info.as_bytes());
            B64.encode(sig.to_bytes())
        }
        SamlSigningKey::Ed25519(sk) => {
            let sig: Signature = sk.sign(signed_info.as_bytes());
            B64.encode(sig.to_bytes())
        }
    };
    let public_key_b64 = signing_key.public_key_b64();

    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="{response_id}" Version="2.0" IssueInstant="{issue_instant}" Destination="{acs_esc}">
  <saml:Issuer xmlns:saml="{NS_SAML}">{issuer_esc}</saml:Issuer>
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
  <ds:Signature xmlns:ds="{NS_DS}">
    {signed_info}
    <ds:SignatureValue>{signature_b64}</ds:SignatureValue>
    <ds:KeyInfo><ds:KeyName>{public_key_b64}</ds:KeyName></ds:KeyInfo>
  </ds:Signature>
  {assertion_core}
</samlp:Response>"#
    );

    let saml_response_b64 = B64.encode(xml.as_bytes());

    SignedSamlResponse {
        response_id,
        assertion_id,
        xml,
        saml_response_b64,
        signature_b64,
        public_key_b64,
    }
}

fn single_elem_ns<'a>(
    nodes: impl Iterator<Item = roxmltree::Node<'a, 'a>>,
    ns: &str,
    name: &str,
) -> Option<roxmltree::Node<'a, 'a>> {
    let mut found: Option<roxmltree::Node<'a, 'a>> = None;
    for node in nodes {
        if node.is_element()
            && node.tag_name().name() == name
            && node.tag_name().namespace() == Some(ns)
        {
            if found.is_some() {
                return None;
            }
            found = Some(node);
        }
    }
    found
}

/// Strictly verifies an `Ed25519` signed SAML 2.0 XML response against `verifying_key` using `roxmltree`
/// DOM traversal (DTD/XXE-free), XML signature-wrapping defenses, algorithm/URI checks,
/// constant-time digest verification, and `Conditions` lifetime bounds.
#[must_use]
pub fn verify_signed_saml_response(xml: &str, verifying_key: &VerifyingKey) -> bool {
    verify_signed_saml_response_with_key(xml, &SamlVerifyingKey::Ed25519(*verifying_key))
}

/// Strictly verifies a signed SAML 2.0 XML response against a [`SamlVerifyingKey`]
/// (`ECDSA P-384` or `Ed25519`).
#[must_use]
pub fn verify_signed_saml_response_with_key(xml: &str, verifying_key: &SamlVerifyingKey) -> bool {
    verify_signed_saml_assertion(xml, verifying_key, None).is_some()
}

/// Verifies an `Ed25519` signed SAML 2.0 XML response with optional expected `Audience` and replay tracking.
#[must_use]
pub fn verify_signed_saml_response_with_replay(
    xml: &str,
    verifying_key: &VerifyingKey,
    expected_audience: Option<&str>,
    state: &VaelspireState,
) -> bool {
    verify_signed_saml_response_with_key_and_replay(
        xml,
        &SamlVerifyingKey::Ed25519(*verifying_key),
        expected_audience,
        state,
    )
}

/// Verifies a signed SAML 2.0 XML response (`ECDSA P-384` or `Ed25519`) with optional expected
/// `Audience` and replay tracking.
#[must_use]
pub fn verify_signed_saml_response_with_key_and_replay(
    xml: &str,
    verifying_key: &SamlVerifyingKey,
    expected_audience: Option<&str>,
    state: &VaelspireState,
) -> bool {
    let Some(assertion_id) = verify_signed_saml_assertion(xml, verifying_key, expected_audience)
    else {
        return false;
    };
    state.record_saml_assertion_id(&assertion_id, Duration::from_secs(300))
}

fn verify_signed_saml_assertion(
    xml: &str,
    verifying_key: &SamlVerifyingKey,
    expected_audience: Option<&str>,
) -> Option<String> {
    let doc = roxmltree::Document::parse(xml).ok()?;

    let sig_node = single_elem_ns(doc.descendants(), NS_DS, "Signature")?;
    let assertion_node = single_elem_ns(doc.descendants(), NS_SAML, "Assertion")?;
    let assertion_id = assertion_node.attribute("ID")?.trim();
    if assertion_id.is_empty() {
        return None;
    }

    let signed_info = single_elem_ns(sig_node.children(), NS_DS, "SignedInfo")?;
    let sig_val_node = single_elem_ns(sig_node.children(), NS_DS, "SignatureValue")?;
    let sig_b64 = sig_val_node.text()?.trim();

    let c14n_alg = single_elem_ns(signed_info.children(), NS_DS, "CanonicalizationMethod")?
        .attribute("Algorithm")?;
    let sig_alg =
        single_elem_ns(signed_info.children(), NS_DS, "SignatureMethod")?.attribute("Algorithm")?;
    let reference = single_elem_ns(signed_info.children(), NS_DS, "Reference")?;
    let ref_uri = reference.attribute("URI")?;
    if ref_uri.strip_prefix('#') != Some(assertion_id) {
        return None;
    }
    let digest_alg =
        single_elem_ns(reference.children(), NS_DS, "DigestMethod")?.attribute("Algorithm")?;
    if c14n_alg != ALG_EXC_C14N {
        return None;
    }
    let digest_b64 = single_elem_ns(reference.children(), NS_DS, "DigestValue")?
        .text()?
        .trim();

    let sig_bytes = B64.decode(sig_b64).ok()?;
    let signed_info_slice = xml.get(signed_info.range())?;
    let assertion_slice = xml.get(assertion_node.range())?;
    let claimed_digest = B64.decode(digest_b64).ok()?;

    match verifying_key {
        SamlVerifyingKey::EcdsaP384(vk) => {
            if sig_alg != ALG_ECDSA_SHA384 || digest_alg != ALG_SHA384 || sig_bytes.len() != 96 {
                return None;
            }
            let sig = P384Signature::from_slice(&sig_bytes).ok()?;
            p384::ecdsa::signature::Verifier::verify(vk, signed_info_slice.as_bytes(), &sig)
                .ok()?;
            let computed_digest = Sha384::digest(assertion_slice.as_bytes());
            if computed_digest.len() != claimed_digest.len()
                || !bool::from(computed_digest.as_slice().ct_eq(&claimed_digest))
            {
                return None;
            }
        }
        SamlVerifyingKey::Ed25519(vk) => {
            if sig_alg != ALG_ED25519 || digest_alg != ALG_SHA256 {
                return None;
            }
            let sig = Signature::from_slice(&sig_bytes).ok()?;
            vk.verify(signed_info_slice.as_bytes(), &sig).ok()?;
            let computed_digest = Sha256::digest(assertion_slice.as_bytes());
            if computed_digest.len() != claimed_digest.len()
                || !bool::from(computed_digest.as_slice().ct_eq(&claimed_digest))
            {
                return None;
            }
        }
    }

    if let Some(cond) = single_elem_ns(assertion_node.children(), NS_SAML, "Conditions") {
        let now = OffsetDateTime::now_utc();
        if let Some(nb_raw) = cond.attribute("NotBefore") {
            let nb = OffsetDateTime::parse(nb_raw, &Rfc3339).ok()?;
            if now + time::Duration::seconds(SAML_CLOCK_SKEW_SECS) < nb {
                return None;
            }
        }
        if let Some(noa_raw) = cond.attribute("NotOnOrAfter") {
            let noa = OffsetDateTime::parse(noa_raw, &Rfc3339).ok()?;
            if now - time::Duration::seconds(SAML_CLOCK_SKEW_SECS) >= noa {
                return None;
            }
        }
        if let Some(exp_aud) = expected_audience {
            let ar = single_elem_ns(cond.children(), NS_SAML, "AudienceRestriction")?;
            let aud = single_elem_ns(ar.children(), NS_SAML, "Audience")?
                .text()?
                .trim();
            if aud != exp_aud {
                return None;
            }
        }
    }

    Some(assertion_id.to_owned())
}

fn valid_saml_acs_url(raw: &str, allow_insecure_loopback: bool) -> bool {
    let Ok(parsed) = url::Url::parse(raw.trim()) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    if parsed.scheme() == "https" {
        return true;
    }
    allow_insecure_loopback
        && parsed.scheme() == "http"
        && (host == "127.0.0.1" || host == "localhost" || host == "::1" || host == "[::1]")
}

#[derive(Deserialize)]
struct CreateSamlSpBody {
    audience: String,
    acs_url: String,
    #[serde(default)]
    name: String,
}

pub(crate) async fn admin_list_saml_sps(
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
    let Ok(rows) = fetch_all(
        &*pool,
        "SELECT id, audience, acs_url, name FROM vs_saml_sp WHERE tenant_id = ? ORDER BY audience ASC",
        &[tid],
    )
    .await
    else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "query failed");
    };
    let sps: Vec<SamlServiceProvider> = rows
        .iter()
        .filter_map(|r| {
            let id = decode_id_cell(r, "id").ok()?.to_string();
            Some(SamlServiceProvider {
                id,
                audience: r.read("audience").unwrap_or_default(),
                acs_url: r.read("acs_url").unwrap_or_default(),
                name: r.read("name").unwrap_or_default(),
            })
        })
        .collect();
    ok_json(json!({ "service_providers": sps }))
}

pub(crate) async fn admin_create_saml_sp(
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
    let body: CreateSamlSpBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let audience = body.audience.trim();
    let acs_url = body.acs_url.trim();
    let name = body.name.trim();
    if audience.is_empty()
        || audience.len() > 255
        || acs_url.len() > 512
        || !valid_saml_acs_url(acs_url, state.config.allow_insecure_upstream)
    {
        return fail(StatusCode::BAD_REQUEST, "invalid SAML audience or acs_url");
    }
    let id = Id::now_v7();
    let now = Timestamp::now_utc().to_string();
    let Ok(params) = (|| -> Result<_, neotales_dbapi::DbError> {
        Ok([
            id_param(id)?,
            id_param(auth.tenant_id())?,
            text_param(audience)?,
            text_param(acs_url)?,
            text_param(name)?,
            text_param(&now)?,
        ])
    })() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    if exec(
        &*pool,
        "INSERT INTO vs_saml_sp (id, tenant_id, audience, acs_url, name, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        &params,
    )
    .await
    .is_err()
    {
        return fail(StatusCode::CONFLICT, "SAML SP already registered");
    }
    created_json(json!(SamlServiceProvider {
        id: id.to_string(),
        audience: audience.to_owned(),
        acs_url: acs_url.to_owned(),
        name: name.to_owned(),
    }))
}

pub(crate) async fn admin_delete_saml_sp(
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
    let Some(raw_id) = request.route("id") else {
        return fail(StatusCode::BAD_REQUEST, "missing sp id");
    };
    let Ok(sp_id) = Id::parse_str(raw_id) else {
        return fail(StatusCode::BAD_REQUEST, "invalid sp id");
    };
    let (Ok(tid), Ok(sid)) = (id_param(auth.tenant_id()), id_param(sp_id)) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    match exec(
        &*pool,
        "DELETE FROM vs_saml_sp WHERE tenant_id = ? AND id = ?",
        &[tid, sid],
    )
    .await
    {
        Ok(0) => fail(StatusCode::NOT_FOUND, "SAML SP not found"),
        Ok(_) => no_content(),
        Err(_) => fail(StatusCode::INTERNAL_SERVER_ERROR, "delete failed"),
    }
}

async fn verify_saml_sp_registered(
    pool: &dyn neotales_dbapi::Pool,
    tenant_id: Id,
    audience: &str,
    acs_url: &str,
) -> Result<(), Response> {
    let Ok(sp_params) = (|| -> Result<_, neotales_dbapi::DbError> {
        Ok([
            id_param(tenant_id)?,
            text_param(audience)?,
            text_param(acs_url)?,
        ])
    })() else {
        return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error"));
    };
    let Ok(sp_rows) = fetch_all(
        pool,
        "SELECT id FROM vs_saml_sp WHERE tenant_id = ? AND audience = ? AND acs_url = ? LIMIT 1",
        &sp_params,
    )
    .await
    else {
        return Err(fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "SAML SP registry lookup failed",
        ));
    };
    if sp_rows.is_empty() {
        return Err(fail(
            StatusCode::FORBIDDEN,
            "SAML Service Provider (audience, acs_url) is not registered for this tenant",
        ));
    }
    Ok(())
}

/// `GET /saml/sso` — issues a signed SAML 2.0 `Response` for an authenticated session
/// strictly against registered `(audience, acs_url)` service providers in the tenant.
pub async fn saml_sso(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Some((user, _)) = authenticate_request(&auth, &request).await else {
        return fail(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    let params = query_params(&request);
    let acs_url = params.get("acs_url").map_or("", String::as_str).trim();
    let audience = params.get("audience").map_or("", String::as_str).trim();
    let relay_state = params.get("relay_state").cloned();
    let app_id = params.get("app_id").map(String::as_str);

    if !valid_saml_acs_url(acs_url, state.config.allow_insecure_upstream) || audience.is_empty() {
        return fail(
            StatusCode::BAD_REQUEST,
            "acs_url must be https:// (or localhost in testing) and audience must be non-empty",
        );
    }

    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::SERVICE_UNAVAILABLE, "database unavailable");
    };
    if let Err(resp) = verify_saml_sp_registered(&*pool, user.tenant_id, audience, acs_url).await {
        return resp;
    }

    let email = resolve_user_email(&dbapi, user.id)
        .await
        .unwrap_or_else(|| format!("{}@vaelspire.local", user.id));
    let Ok(access) = resolve_effective_access(&*pool, user.tenant_id, user.id, app_id).await else {
        return fail(StatusCode::SERVICE_UNAVAILABLE, "RBAC lookup failed");
    };

    let signed = build_signed_saml_response_with_key(
        &state.saml_signing_key,
        &state.config.issuer_url,
        acs_url,
        audience,
        user.id,
        &email,
        &access.roles,
        &access.groups,
        Timestamp::now_utc(),
    );

    render_saml_sso_response(&request, acs_url, relay_state.as_deref(), &signed)
}

fn render_saml_sso_response(
    request: &Request,
    acs_url: &str,
    relay_state: Option<&str>,
    signed: &SignedSamlResponse,
) -> Response {
    if request
        .header(header::ACCEPT)
        .is_some_and(|v| v.contains("application/json"))
    {
        return Response::from_http(
            (
                StatusCode::OK,
                [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
                Json(json!({
                    "response_id": signed.response_id,
                    "assertion_id": signed.assertion_id,
                    "acs_url": acs_url,
                    "relay_state": relay_state,
                    "saml_response": signed.saml_response_b64,
                    "signature": signed.signature_b64,
                    "public_key": signed.public_key_b64,
                    "xml": signed.xml,
                })),
            )
                .into_response(),
        );
    }

    let acs_esc = xml_escape(acs_url);
    let relay_input = relay_state.map_or_else(String::new, |rs| {
        format!(
            r#"<input type="hidden" name="RelayState" value="{}"/>"#,
            xml_escape(rs)
        )
    });
    let html = format!(
        r#"<!doctype html>
<html><body onload="document.forms[0].submit()">
<form method="post" action="{acs_esc}">
<input type="hidden" name="SAMLResponse" value="{}"/>
{relay_input}
<noscript><button type="submit">Continue to Service Provider</button></noscript>
</form>
</body></html>"#,
        signed.saml_response_b64
    );
    Response::from_http(
        (
            StatusCode::OK,
            [
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/html; charset=utf-8"),
                ),
                (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
                (header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")),
                (
                    header::X_CONTENT_TYPE_OPTIONS,
                    HeaderValue::from_static("nosniff"),
                ),
                (
                    header::REFERRER_POLICY,
                    HeaderValue::from_static("no-referrer"),
                ),
            ],
            html,
        )
            .into_response(),
    )
}

fn saml_attr(name: &str, values: &[String]) -> String {
    let mut out = format!(r#"<saml:Attribute Name="{}">"#, xml_escape(name));
    for val in values {
        let _ = write!(
            out,
            "<saml:AttributeValue>{}</saml:AttributeValue>",
            xml_escape(val)
        );
    }
    out.push_str("</saml:Attribute>");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_saml_response_verifies_and_rejects_tampering_and_xsw() {
        let sk = derive_saml_signing_key(&[0x42_u8; 32]);
        let signed = build_signed_saml_response(
            &sk,
            "https://auth.acme.test",
            "https://sp.acme.test/saml/acs",
            "https://sp.acme.test",
            Id::now_v7(),
            "alice@acme.test",
            &["admin".to_owned()],
            &["engineering".to_owned()],
            Timestamp::now_utc(),
        );
        assert!(verify_signed_saml_response(
            &signed.xml,
            &sk.verifying_key()
        ));

        let tampered = signed.xml.replace("alice@acme.test", "mallory@acme.test");
        assert!(!verify_signed_saml_response(&tampered, &sk.verifying_key()));

        // XSW check: injected decoy <saml:Assertion> or <ds:DigestValue> earlier in XML must fail.
        let forged_body = format!(
            "<saml:Assertion xmlns:saml=\"{NS_SAML}\" ID=\"_evil\" Version=\"2.0\" IssueInstant=\"2026-01-01T00:00:00Z\"/>"
        );
        let xsw = signed.xml.replacen(
            "<samlp:Status>",
            &format!("<ds:DigestValue xmlns:ds=\"{NS_DS}\">fake</ds:DigestValue>{forged_body}<samlp:Status>"),
            1,
        );
        assert!(!verify_signed_saml_response(&xsw, &sk.verifying_key()));
    }

    #[test]
    fn p384_saml_response_verifies_and_rejects_tamper_xsw_and_wrong_key() {
        let sk_p384 = derive_saml_key_for_alg(&[0x42_u8; 32], SamlSigningAlg::EcdsaP384);
        let sk_ed = derive_saml_key_for_alg(&[0x42_u8; 32], SamlSigningAlg::Ed25519);
        let signed = build_signed_saml_response_with_key(
            &sk_p384,
            "https://auth.acme.test",
            "https://sp.acme.test/saml/acs",
            "https://sp.acme.test",
            Id::now_v7(),
            "alice@acme.test",
            &["admin".to_owned()],
            &["engineering".to_owned()],
            Timestamp::now_utc(),
        );
        assert!(signed.xml.contains(ALG_ECDSA_SHA384));
        assert!(signed.xml.contains(ALG_SHA384));
        assert!(verify_signed_saml_response_with_key(
            &signed.xml,
            &sk_p384.verifying_key()
        ));
        assert!(!verify_signed_saml_response_with_key(
            &signed.xml,
            &sk_ed.verifying_key()
        ));

        let tampered = signed.xml.replace("alice@acme.test", "mallory@acme.test");
        assert!(!verify_signed_saml_response_with_key(
            &tampered,
            &sk_p384.verifying_key()
        ));

        let forged_body = format!(
            "<saml:Assertion xmlns:saml=\"{NS_SAML}\" ID=\"_evil\" Version=\"2.0\" IssueInstant=\"2026-01-01T00:00:00Z\"/>"
        );
        let xsw = signed.xml.replacen(
            "<samlp:Status>",
            &format!("<ds:DigestValue xmlns:ds=\"{NS_DS}\">fake</ds:DigestValue>{forged_body}<samlp:Status>"),
            1,
        );
        assert!(!verify_signed_saml_response_with_key(
            &xsw,
            &sk_p384.verifying_key()
        ));
    }
}
