export interface DiscoveryDoc {
	service: string;
	edition: string;
	version: string;
	issuer: string;
	tenant_id: string;
	ui_mode: string;
	privacy?: {
		pii_log_mode: string;
		audit_ip_mode: string;
		ip_source: string;
	};
	session_policy?: {
		sliding: boolean;
		idle_secs: number;
		max_lifetime_secs?: number | null;
	};
	passkey?: {
		enabled: boolean;
		rp_id: string;
		rp_origin: string;
	};
	alerts?: {
		enabled: boolean;
		sinks: string[];
	};
	cookies: {
		session: string;
		csrf: string;
	};
	endpoints: Record<string, string>;
}

export interface SessionInfo {
	id: string;
	user_id: string;
	tenant_id: string;
	expires_at: string;
	created_at?: string;
}

export interface ApiKeyInfo {
	id: string;
	name?: string;
	prefix?: string;
	scopes?: string[];
	created_at?: string;
	expires_at?: string | null;
}

export interface OidcClientSummary {
	client_id: string;
	name: string;
	confidential: boolean;
	redirect_uris: string[];
	allowed_scopes: string[];
	require_pkce: boolean;
	owner_user_id?: string | null;
	client_kind?: string;
	suspended?: boolean;
	suspended_reason?: string;
	allowed_resources?: string[];
	allow_token_exchange?: boolean;
	allow_device_flow?: boolean;
	max_session_grant_secs?: number;
}

export interface ScimUser {
	id: string;
	userName: string;
	active: boolean;
	emails?: Array<{ value: string; primary?: boolean }>;
}

export interface MetricsSummary {
	http2xx: number;
	http4xx: number;
	http5xx: number;
	forwardAuthAllow: number;
	forwardAuthDeny: number;
	raw: string;
}

let cachedCsrfCookieName = 'neotales.csrf';

export interface RuntimeRoutes {
	authPrefix: string;
	apiPrefix: string;
	oidcPrefix: string;
}

const runtimeRoutes: RuntimeRoutes = {
	authPrefix: '',
	apiPrefix: '',
	oidcPrefix: ''
};

let routesInitPromise: Promise<RuntimeRoutes> | null = null;

function normalizePrefix(prefix?: string | null): string {
	if (!prefix) return '';
	const trimmed = prefix.trim().replace(/\/+$/, '');
	if (!trimmed || trimmed === '/') return '';
	return trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
}

function applyRoutes(patch?: Partial<RuntimeRoutes> | null): void {
	if (!patch) return;
	if (patch.authPrefix !== undefined) runtimeRoutes.authPrefix = normalizePrefix(patch.authPrefix);
	if (patch.apiPrefix !== undefined) runtimeRoutes.apiPrefix = normalizePrefix(patch.apiPrefix);
	if (patch.oidcPrefix !== undefined) runtimeRoutes.oidcPrefix = normalizePrefix(patch.oidcPrefix);
}

if (typeof window !== 'undefined') {
	const injected = (window as Window & { __VAELSPIRE_ROUTES__?: Partial<RuntimeRoutes> })
		.__VAELSPIRE_ROUTES__;
	applyRoutes(injected);
}

export async function initRuntimeRoutes(): Promise<RuntimeRoutes> {
	if (typeof window === 'undefined') return { ...runtimeRoutes };
	const win = window as Window & { __VAELSPIRE_ROUTES__?: Partial<RuntimeRoutes> };
	if (win.__VAELSPIRE_ROUTES__) {
		applyRoutes(win.__VAELSPIRE_ROUTES__);
		return { ...runtimeRoutes };
	}
	if (!routesInitPromise) {
		routesInitPromise = fetch('/ui-config.json', { credentials: 'same-origin' })
			.then(async (res) => {
				if (res.ok) {
					const cfg = (await res.json()) as Partial<RuntimeRoutes>;
					applyRoutes(cfg);
				}
				return { ...runtimeRoutes };
			})
			.catch(() => ({ ...runtimeRoutes }));
	}
	return routesInitPromise;
}

export function getRuntimeRoutes(): RuntimeRoutes {
	return { ...runtimeRoutes };
}

function joinPrefix(prefix: string, path: string): string {
	const normalizedPath = path.startsWith('/') ? path : `/${path}`;
	return `${prefix}${normalizedPath}`;
}

export function isSafeRelativePath(path: string | null | undefined): path is string {
	return Boolean(path && path.startsWith('/') && !path.startsWith('//') && !path.startsWith('/\\'));
}

export function isSafeHttpUrl(url: string | null | undefined): string | null {
	if (!url) return null;
	try {
		const parsed = new URL(url, window.location.origin);
		if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
			return parsed.toString();
		}
	} catch {
		return null;
	}
	return null;
}

export function authUrl(path: string): string {
	return joinPrefix(runtimeRoutes.authPrefix, path);
}

export function apiUrl(path: string): string {
	return joinPrefix(runtimeRoutes.apiPrefix, path);
}

export function oidcUrl(path: string): string {
	return joinPrefix(runtimeRoutes.oidcPrefix, path);
}

export function readCookie(name: string): string | null {
	if (typeof document === 'undefined') return null;
	const parts = document.cookie.split(';');
	for (const part of parts) {
		const idx = part.indexOf('=');
		if (idx === -1) continue;
		const k = part.slice(0, idx).trim();
		if (k === name) {
			return decodeURIComponent(part.slice(idx + 1).trim());
		}
	}
	return null;
}

async function ensureCsrfToken(): Promise<string | null> {
	await initRuntimeRoutes();
	let token = readCookie(cachedCsrfCookieName);
	if (token) return token;
	// GET /session sets the CSRF cookie if absent even when unauthenticated.
	await fetch(authUrl('/session'), { credentials: 'same-origin' }).catch(() => {});
	token = readCookie(cachedCsrfCookieName);
	return token;
}

async function requestJson<T>(
	pathOrResolver: string | (() => string),
	init: RequestInit = {},
	requireCsrf = false
): Promise<T> {
	await initRuntimeRoutes();
	const path = typeof pathOrResolver === 'function' ? pathOrResolver() : pathOrResolver;
	const headers = new Headers(init.headers ?? {});
	if (init.body && !headers.has('content-type')) {
		headers.set('content-type', 'application/json');
	}
	if (requireCsrf) {
		const csrf = await ensureCsrfToken();
		if (csrf) {
			headers.set('x-csrf-token', csrf);
		}
	}
	const res = await fetch(path, {
		...init,
		headers,
		credentials: 'same-origin'
	});
	const text = await res.text();
	let data: unknown = null;
	if (text) {
		try {
			data = JSON.parse(text);
		} catch {
			data = text;
		}
	}
	if (!res.ok) {
		const errMsg =
			typeof data === 'object' && data !== null && 'error' in data
				? String((data as { error: unknown }).error)
				: typeof data === 'object' && data !== null && 'detail' in data
					? String((data as { detail: unknown }).detail)
					: `HTTP ${res.status}`;
		throw new Error(errMsg);
	}
	return data as T;
}

export async function getDiscovery(): Promise<DiscoveryDoc> {
	const doc = await requestJson<DiscoveryDoc>(() => apiUrl('/.well-known/vaelspire'));
	if (doc.cookies?.csrf) {
		cachedCsrfCookieName = doc.cookies.csrf;
	}
	return doc;
}

export async function getHealth(): Promise<{ status: string; version: string; edition: string }> {
	return requestJson(() => apiUrl('/health'));
}

export async function getReady(): Promise<{ status: string; store: string; tenant_id?: string }> {
	return requestJson(() => apiUrl('/ready'));
}

export async function getMetrics(): Promise<MetricsSummary> {
	await initRuntimeRoutes();
	const res = await fetch(apiUrl('/metrics'), { credentials: 'same-origin' });
	const raw = await res.text();
	const parseCounter = (pattern: RegExp): number => {
		let sum = 0;
		for (const line of raw.split('\n')) {
			if (line.startsWith('#')) continue;
			const m = line.match(pattern);
			if (m) {
				sum += Number(m[1]) || 0;
			}
		}
		return sum;
	};
	return {
		http2xx: parseCounter(/^vaelspire_http_responses_total\{class="2xx"\}\s+(\d+)/),
		http4xx: parseCounter(/^vaelspire_http_responses_total\{class="4xx"\}\s+(\d+)/),
		http5xx: parseCounter(/^vaelspire_http_responses_total\{class="5xx"\}\s+(\d+)/),
		forwardAuthAllow: parseCounter(
			/^vaelspire_forward_auth_total\{outcome="allow"[^}]*\}\s+(\d+)/
		),
		forwardAuthDeny: parseCounter(
			/^vaelspire_forward_auth_total\{outcome="deny"[^}]*\}\s+(\d+)/
		),
		raw
	};
}

export async function getCurrentSession(): Promise<SessionInfo | null> {
	await initRuntimeRoutes();
	const res = await fetch(authUrl('/session'), { credentials: 'same-origin' });
	if (res.status === 401 || res.status === 404) return null;
	if (!res.ok) return null;
	return (await res.json()) as SessionInfo;
}

export async function signUp(email: string, password: string): Promise<unknown> {
	return requestJson(
		() => authUrl('/sign-up'),
		{
			method: 'POST',
			body: JSON.stringify({ email, password })
		},
		true
	);
}

export async function signIn(email: string, password: string): Promise<unknown> {
	return requestJson(
		() => authUrl('/sign-in'),
		{
			method: 'POST',
			body: JSON.stringify({ email, password })
		},
		true
	);
}

export async function signOut(): Promise<void> {
	await requestJson(() => authUrl('/sign-out'), { method: 'POST' }, true);
}

export async function listSessions(): Promise<SessionInfo[]> {
	const res = await requestJson<SessionInfo[] | { sessions: SessionInfo[] }>(() =>
		authUrl('/sessions')
	);
	return Array.isArray(res) ? res : (res.sessions ?? []);
}

export async function revokeSession(id: string): Promise<void> {
	await requestJson(() => authUrl(`/sessions/${encodeURIComponent(id)}`), { method: 'DELETE' }, true);
}

export async function listApiKeys(): Promise<ApiKeyInfo[]> {
	const res = await requestJson<ApiKeyInfo[] | { api_keys: ApiKeyInfo[]; keys?: ApiKeyInfo[] }>(
		() => authUrl('/api-keys')
	);
	if (Array.isArray(res)) return res;
	return res.api_keys ?? res.keys ?? [];
}

export async function createApiKey(
	name: string,
	scopes: string[]
): Promise<{ id?: string; token?: string; key?: string; secret?: string }> {
	return requestJson(
		() => authUrl('/api-keys'),
		{
			method: 'POST',
			body: JSON.stringify({ name, scopes })
		},
		true
	);
}

export async function revokeApiKey(id: string): Promise<void> {
	await requestJson(() => authUrl(`/api-keys/${encodeURIComponent(id)}`), { method: 'DELETE' }, true);
}

export async function listOidcClients(): Promise<OidcClientSummary[]> {
	const res = await requestJson<{ clients: OidcClientSummary[] }>(() =>
		apiUrl('/admin/oidc/clients')
	);
	return res.clients ?? [];
}

export async function createOidcClient(payload: {
	client_id: string;
	name: string;
	confidential: boolean;
	redirect_uris: string[];
	allowed_scopes: string[];
	require_pkce?: boolean;
}): Promise<{
	client_id: string;
	name: string;
	confidential: boolean;
	redirect_uris: string[];
	allowed_scopes: string[];
	require_pkce?: boolean;
	client_secret?: string | null;
}> {
	return requestJson(
		() => apiUrl('/admin/oidc/clients'),
		{
			method: 'POST',
			body: JSON.stringify(payload)
		},
		true
	);
}

export async function approveOidcAuthorization(payload: {
	client_id: string;
	redirect_uri: string;
	scope: string;
	nonce?: string;
	code_challenge?: string;
	code_challenge_method?: string;
	state?: string;
	resource?: string;
	dpop_jkt?: string;
}): Promise<{ code: string; redirect_to: string }> {
	return requestJson(
		() => oidcUrl('/oauth2/authorize'),
		{
			method: 'POST',
			body: JSON.stringify(payload)
		},
		true
	);
}

export async function listScimUsers(): Promise<ScimUser[]> {
	const res = await requestJson<{ Resources: ScimUser[] }>(() => apiUrl('/scim/v2/Users'));
	return res.Resources ?? [];
}

export async function createScimUser(email: string, password: string): Promise<ScimUser> {
	return requestJson(
		() => apiUrl('/scim/v2/Users'),
		{
			method: 'POST',
			body: JSON.stringify({
				userName: email,
				password,
				active: true
			})
		},
		true
	);
}

export async function deleteScimUser(id: string): Promise<void> {
	await requestJson(() => apiUrl(`/scim/v2/Users/${encodeURIComponent(id)}`), { method: 'DELETE' }, true);
}

// --- Passkey (WebAuthn) APIs ---

export async function passkeyRegisterBegin(rpId: string, origin: string): Promise<Record<string, unknown>> {
	return requestJson(() => authUrl('/passkey/register/begin'), {
		method: 'POST',
		body: JSON.stringify({ rp_id: rpId, origin })
	}, true);
}

export async function passkeyRegisterFinish(
	rpId: string,
	origin: string,
	credential: Record<string, unknown>
): Promise<void> {
	await requestJson(() => authUrl('/passkey/register/finish'), {
		method: 'POST',
		body: JSON.stringify({ rp_id: rpId, origin, credential })
	}, true);
}

export async function passkeyLoginBegin(
	email: string,
	rpId: string,
	origin: string
): Promise<Record<string, unknown>> {
	return requestJson(() => authUrl('/passkey/login/begin'), {
		method: 'POST',
		body: JSON.stringify({ email, rp_id: rpId, origin })
	}, true);
}

export async function passkeyLoginFinish(
	rpId: string,
	origin: string,
	credential: Record<string, unknown>
): Promise<unknown> {
	return requestJson(() => authUrl('/passkey/login/finish'), {
		method: 'POST',
		body: JSON.stringify({ rp_id: rpId, origin, credential })
	}, true);
}

// --- GDPR Export & Erasure ---

export async function exportOwnGdprData(): Promise<Record<string, unknown>> {
	return requestJson(() => apiUrl('/account/export'));
}

export async function eraseOwnAccount(): Promise<void> {
	await requestJson(() => apiUrl('/account/erase'), { method: 'DELETE' }, true);
}

// --- Self-Service Org Policy, Domains, IdP, SCIM Tokens & Home Realm Discovery ---

export interface OrgPolicy {
	email_policy: 'allow_public' | 'business_domains_only' | 'verified_domains_only';
	session_sliding: boolean;
	session_idle_secs: number;
	session_absolute_secs: number;
	break_glass_enabled: boolean;
}

export interface OrgDomain {
	id: string;
	domain: string;
	txt_record_name: string;
	verification_token: string;
	verified: boolean;
	verified_at?: string | null;
}

export interface OrgIdp {
	id: string;
	name: string;
	protocol: string;
	issuer_url: string;
	client_id: string;
	has_client_secret: boolean;
	has_metadata_xml: boolean;
	jit_provisioning: boolean;
	default_role: string;
	group_claim: string;
	enabled: boolean;
}

export async function discoverHomeRealm(email: string): Promise<{
	mode: 'sso' | 'local';
	domain_verified: boolean;
	email_policy: string;
	allowed: boolean;
	reason?: string;
	break_glass_enabled: boolean;
	idp?: { id: string; name: string; protocol: string; issuer_url: string };
}> {
	return requestJson(() => apiUrl('/auth/discover'), {
		method: 'POST',
		body: JSON.stringify({ email })
	});
}

export async function getOrgPolicy(): Promise<OrgPolicy> {
	return requestJson(() => apiUrl('/org/portal/policy'));
}

export async function updateOrgPolicy(policy: OrgPolicy): Promise<OrgPolicy> {
	return requestJson(() => apiUrl('/org/portal/policy'), {
		method: 'PUT',
		body: JSON.stringify(policy)
	}, true);
}

export async function listOrgDomains(): Promise<OrgDomain[]> {
	const res = await requestJson<{ domains: OrgDomain[] }>(() => apiUrl('/org/portal/domains'));
	return res.domains ?? [];
}

export async function addOrgDomain(domain: string): Promise<OrgDomain> {
	return requestJson(() => apiUrl('/org/portal/domains'), {
		method: 'POST',
		body: JSON.stringify({ domain })
	}, true);
}

export async function verifyOrgDomain(id: string, dohUrl?: string): Promise<OrgDomain> {
	return requestJson(() => apiUrl(`/org/portal/domains/${encodeURIComponent(id)}/verify`), {
		method: 'POST',
		body: JSON.stringify(dohUrl ? { doh_url: dohUrl } : {})
	}, true);
}

export async function listOrgIdps(): Promise<OrgIdp[]> {
	const res = await requestJson<{ idps: OrgIdp[] }>(() => apiUrl('/org/portal/idps'));
	return res.idps ?? [];
}

export async function createOrgIdp(payload: {
	name: string;
	protocol: 'oidc' | 'saml';
	issuer_url: string;
	client_id: string;
	client_secret: string;
	metadata_xml: string;
	jit_provisioning: boolean;
	default_role: string;
	group_claim: string;
	enabled: boolean;
}): Promise<OrgIdp> {
	return requestJson(() => apiUrl('/org/portal/idps'), {
		method: 'POST',
		body: JSON.stringify(payload)
	}, true);
}

export async function testOrgIdp(id: string): Promise<{ ok: boolean; checks: Array<{ check: string; ok: boolean }> }> {
	return requestJson(() => apiUrl(`/org/portal/idps/${encodeURIComponent(id)}/test`), { method: 'POST' }, true);
}

export async function deleteOrgIdp(id: string): Promise<void> {
	await requestJson(() => apiUrl(`/org/portal/idps/${encodeURIComponent(id)}`), { method: 'DELETE' }, true);
}

export async function createScimToken(name: string): Promise<{ id: string; name: string; token: string }> {
	return requestJson(() => apiUrl('/org/portal/scim-tokens'), {
		method: 'POST',
		body: JSON.stringify({ name })
	}, true);
}

// --- Org-Wide & Per-App RBAC ---

export interface AppRole {
	id: string;
	app_id?: string | null;
	name: string;
	description: string;
}

export interface AppPermission {
	id: string;
	app_id?: string | null;
	name: string;
	description: string;
}

export interface RbacGroup {
	id: string;
	name: string;
	external_id?: string | null;
}

export async function listRbacRoles(): Promise<AppRole[]> {
	const res = await requestJson<{ roles: AppRole[] }>(() => apiUrl('/admin/rbac/roles'));
	return res.roles ?? [];
}

export async function createRbacRole(name: string, appId?: string, description = ''): Promise<AppRole> {
	return requestJson(() => apiUrl('/admin/rbac/roles'), {
		method: 'POST',
		body: JSON.stringify({ name, app_id: appId || null, description })
	}, true);
}

export async function listRbacPermissions(): Promise<AppPermission[]> {
	const res = await requestJson<{ permissions: AppPermission[] }>(() =>
		apiUrl('/admin/rbac/permissions')
	);
	return res.permissions ?? [];
}

export async function createRbacPermission(name: string, appId?: string, description = ''): Promise<AppPermission> {
	return requestJson(() => apiUrl('/admin/rbac/permissions'), {
		method: 'POST',
		body: JSON.stringify({ name, app_id: appId || null, description })
	}, true);
}

export async function grantPermissionToRole(roleId: string, permId: string): Promise<void> {
	await requestJson(() => apiUrl(`/admin/rbac/roles/${encodeURIComponent(roleId)}/permissions/${encodeURIComponent(permId)}`), {
		method: 'POST'
	}, true);
}

export async function listRbacGroups(): Promise<RbacGroup[]> {
	const res = await requestJson<{ groups: RbacGroup[] }>(() => apiUrl('/admin/rbac/groups'));
	return res.groups ?? [];
}

export async function createRbacGroup(name: string, externalId?: string): Promise<RbacGroup> {
	return requestJson(() => apiUrl('/admin/rbac/groups'), {
		method: 'POST',
		body: JSON.stringify({ name, external_id: externalId || null })
	}, true);
}

export async function assignRoleToGroup(groupId: string, roleId: string): Promise<void> {
	await requestJson(() => apiUrl(`/admin/rbac/groups/${encodeURIComponent(groupId)}/roles/${encodeURIComponent(roleId)}`), {
		method: 'POST'
	}, true);
}

export async function getEffectiveAccess(userId: string, appId?: string): Promise<{
	groups: string[];
	roles: string[];
	permissions: string[];
}> {
	const qs = appId ? `?app_id=${encodeURIComponent(appId)}` : '';
	return requestJson(() => apiUrl(`/admin/rbac/users/${encodeURIComponent(userId)}/effective${qs}`));
}

// --- Alerts & Prometheus Metrics ---

export interface AlertTestOutcome {
	sink: string;
	ok: boolean;
	attempts: number;
	error?: string | null;
}

export interface AlertTestResponse {
	enabled: boolean;
	succeeded?: number;
	failed?: number;
	outcomes?: AlertTestOutcome[];
	message?: string;
}

export async function sendTestAlert(payload: {
	severity: 'info' | 'warn' | 'critical';
	title?: string;
	summary?: string;
}): Promise<AlertTestResponse> {
	return requestJson(
		() => apiUrl('/admin/alerts/test'),
		{
			method: 'POST',
			body: JSON.stringify(payload)
		},
		true
	);
}

export async function getMetricsRaw(): Promise<string> {
	await initRuntimeRoutes();
	const res = await fetch(apiUrl('/metrics'), { credentials: 'include' });
	if (!res.ok) throw new Error(`HTTP ${res.status}`);
	return res.text();
}

// --- Protected Sites & Reverse-Proxy Outpost ---

export interface ProxyApp {
	id: string;
	slug: string;
	name: string;
	external_host: string;
	path_prefix: string;
	app_id?: string | null;
	required_roles: string[];
	required_groups: string[];
	skip_paths: string[];
	upstream_url: string;
	enabled: boolean;
	allow_bots: boolean;
}

export async function listProxyApps(): Promise<ProxyApp[]> {
	const res = await requestJson<{ apps: ProxyApp[] }>(() => apiUrl('/admin/proxy/apps'));
	return res.apps ?? [];
}

export async function createProxyApp(payload: {
	slug: string;
	name: string;
	external_host: string;
	path_prefix?: string;
	app_id?: string | null;
	required_roles?: string[];
	required_groups?: string[];
	skip_paths?: string[];
	upstream_url?: string;
	enabled?: boolean;
	allow_bots?: boolean;
}): Promise<ProxyApp> {
	return requestJson(
		() => apiUrl('/admin/proxy/apps'),
		{
			method: 'POST',
			body: JSON.stringify(payload)
		},
		true
	);
}

export async function deleteProxyApp(id: string): Promise<void> {
	await requestJson(
		() => apiUrl(`/admin/proxy/apps/${encodeURIComponent(id)}`),
		{ method: 'DELETE' },
		true
	);
}

export async function checkRedirectTarget(
	next: string
): Promise<{ allowed: boolean; target?: string }> {
	return requestJson(() =>
		apiUrl(`/auth/redirect-check?next=${encodeURIComponent(next)}`)
	);
}

// --- Bot Accounts, Email/Domain Rules & Agent Sessions ---

export interface EmailRule {
	id: string;
	scope: string;
	tenant_id: string;
	rule_kind: 'block_email' | 'block_domain' | 'bot_domain';
	pattern: string;
	note: string;
	created_at: string;
}

export interface BotPolicy {
	block_known_bot_domains: boolean;
	block_existing_on_login: boolean;
	restrict_bot_sensitive_actions: boolean;
	bot_rate_limit_per_min: number;
	require_client_owner: boolean;
	bot_max_token_ttl_secs: number;
	bot_forbidden_scopes: string[];
}

export interface BotUserRow {
	id: string;
	email: string;
	status: string;
	account_kind: 'human' | 'bot' | 'service_account';
	is_bot: boolean;
	bot_signal: string;
	matched_domain: string;
	manual_override: boolean;
}

export interface AgentSessionGrant {
	id: string;
	client_id: string;
	scope: string;
	resource: string;
	label: string;
	expires_at: string;
	revoked_at?: string | null;
	created_at: string;
}

export async function listEmailRules(): Promise<{
	rules: EmailRule[];
	known_bot_domains: string[];
	policy: BotPolicy;
}> {
	return requestJson(() => apiUrl('/admin/email-rules'));
}

export async function createEmailRule(payload: {
	scope: 'tenant' | 'global';
	rule_kind: 'block_email' | 'block_domain' | 'bot_domain';
	pattern: string;
	note?: string;
	revoke_existing?: boolean;
}): Promise<{ rule: EmailRule; revoked_users: number }> {
	return requestJson(
		() => apiUrl('/admin/email-rules'),
		{
			method: 'POST',
			body: JSON.stringify(payload)
		},
		true
	);
}

export async function deleteEmailRule(id: string): Promise<void> {
	await requestJson(
		() => apiUrl(`/admin/email-rules/${encodeURIComponent(id)}`),
		{ method: 'DELETE' },
		true
	);
}

export async function updateBotPolicy(policy: BotPolicy): Promise<BotPolicy> {
	return requestJson(
		() => apiUrl('/admin/bot-policy'),
		{
			method: 'PUT',
			body: JSON.stringify(policy)
		},
		true
	);
}

export async function listBotUsers(): Promise<BotUserRow[]> {
	const res = await requestJson<{ users: BotUserRow[] }>(() => apiUrl('/admin/users/bots'));
	return res.users ?? [];
}

export async function setUserAccountKind(
	userId: string,
	accountKind: 'human' | 'bot' | 'service_account'
): Promise<void> {
	await requestJson(
		() => apiUrl(`/admin/users/${encodeURIComponent(userId)}/account-kind`),
		{
			method: 'PUT',
			body: JSON.stringify({ account_kind: accountKind, manual_override: true })
		},
		true
	);
}

export async function updateOidcClientLifecycle(
	clientId: string,
	payload: {
		suspended?: boolean;
		suspended_reason?: string;
		owner_user_id?: string;
		client_kind?: string;
		allow_token_exchange?: boolean;
		allow_device_flow?: boolean;
	}
): Promise<void> {
	await requestJson(
		() => apiUrl(`/admin/oidc/clients/${encodeURIComponent(clientId)}/lifecycle`),
		{
			method: 'PATCH',
			body: JSON.stringify(payload)
		},
		true
	);
}

export async function listAgentSessions(): Promise<AgentSessionGrant[]> {
	const res = await requestJson<{ sessions: AgentSessionGrant[] }>(() =>
		apiUrl('/agent-sessions')
	);
	return res.sessions ?? [];
}

export async function revokeAgentSession(id: string): Promise<void> {
	await requestJson(
		() => apiUrl(`/agent-sessions/${encodeURIComponent(id)}`),
		{ method: 'DELETE' },
		true
	);
}

export async function inspectDeviceCode(userCode: string): Promise<{
	user_code: string;
	client_id: string;
	client_name: string;
	scope: string;
	resource: string;
	status: string;
	expires_at: string;
}> {
	return requestJson(() =>
		oidcUrl(`/oauth2/device?user_code=${encodeURIComponent(userCode)}`)
	);
}

export async function approveDeviceCode(payload: {
	user_code: string;
	approve: boolean;
	session_scoped?: boolean;
	session_label?: string;
}): Promise<{ user_code: string; status: string; session_grant_id?: string | null }> {
	return requestJson(
		() => oidcUrl('/oauth2/device/approve'),
		{
			method: 'POST',
			body: JSON.stringify(payload)
		},
		true
	);
}
