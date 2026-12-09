<script lang="ts">
	import { base } from '$app/paths';
	import { onMount } from 'svelte';
	import {
		createEmailRule,
		createOidcClient,
		createProxyApp,
		createScimUser,
		deleteEmailRule,
		deleteProxyApp,
		deleteScimUser,
		getCurrentSession,
		getMetrics,
		listBotUsers,
		listEmailRules,
		listOidcClients,
		listProxyApps,
		listScimUsers,
		setUserAccountKind,
		updateBotPolicy,
		updateOidcClientLifecycle,
		type BotPolicy,
		type BotUserRow,
		type EmailRule,
		type MetricsSummary,
		type OidcClientSummary,
		type ProxyApp,
		type ScimUser,
		type SessionInfo
	} from '$lib/api';

	let session = $state<SessionInfo | null>(null);
	let metrics = $state<MetricsSummary | null>(null);
	let clients = $state<OidcClientSummary[]>([]);
	let proxyApps = $state<ProxyApp[]>([]);
	let users = $state<ScimUser[]>([]);
	let loading = $state(true);
	let error = $state<string | null>(null);

	// Protected site / proxy outpost form
	let proxySlug = $state('grafana');
	let proxyName = $state('Grafana Telemetry');
	let proxyHost = $state('grafana.acme.test');
	let proxyPrefix = $state('/');
	let proxyAppId = $state('');
	let proxyRoles = $state('');
	let proxyGroups = $state('');
	let proxySkipPaths = $state('/healthz');
	let proxyUpstreamUrl = $state('');
	let proxyAllowBots = $state(true);
	let creatingProxy = $state(false);

	// New OIDC client form
	let clientId = $state('vaelsgard');
	let clientName = $state('Vaelsgard App');
	let clientKind = $state<'confidential' | 'public'>('confidential');
	let redirectUri = $state('https://vaelsgard.local/auth/callback');
	let scopesText = $state('openid email profile offline_access');
	let requirePkce = $state(true);
	let issuedSecret = $state<{ clientId: string; secret: string } | null>(null);
	let creatingClient = $state(false);

	// New SCIM user form
	let scimEmail = $state('');
	let scimPassword = $state('');
	let creatingUser = $state(false);

	// Bot detection & email/domain blocklist state
	let emailRules = $state<EmailRule[]>([]);
	let knownBotDomains = $state<string[]>([]);
	let botUsers = $state<BotUserRow[]>([]);
	let botPolicy = $state<BotPolicy>({
		block_known_bot_domains: false,
		block_existing_on_login: false,
		restrict_bot_sensitive_actions: false,
		bot_rate_limit_per_min: 0,
		require_client_owner: false,
		bot_max_token_ttl_secs: 0,
		bot_forbidden_scopes: []
	});
	let forbiddenScopesText = $state('');
	let ruleScope = $state<'tenant' | 'global'>('tenant');
	let ruleKind = $state<'block_email' | 'block_domain' | 'bot_domain'>('block_domain');
	let rulePattern = $state('');
	let ruleNote = $state('');
	let ruleRevokeExisting = $state(false);
	let savingBot = $state(false);

	async function loadAdmin() {
		loading = true;
		error = null;
		try {
			const [s, m] = await Promise.all([getCurrentSession(), getMetrics()]);
			session = s;
			metrics = m;
			if (s) {
				const [c, u, p, er, bu] = await Promise.all([
					listOidcClients(),
					listScimUsers(),
					listProxyApps(),
					listEmailRules(),
					listBotUsers()
				]);
				clients = c;
				users = u;
				proxyApps = p;
				emailRules = er.rules ?? [];
				knownBotDomains = er.known_bot_domains ?? [];
				botPolicy = er.policy;
				forbiddenScopesText = (er.policy.bot_forbidden_scopes ?? []).join(', ');
				botUsers = bu;
			}
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to load admin console';
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadAdmin();
	});

	async function handleCreateClient(event: SubmitEvent) {
		event.preventDefault();
		creatingClient = true;
		error = null;
		issuedSecret = null;
		try {
			const res = await createOidcClient({
				client_id: clientId.trim(),
				name: clientName.trim(),
				confidential: clientKind === 'confidential',
				redirect_uris: redirectUri
					.split(',')
					.map((u) => u.trim())
					.filter(Boolean),
				allowed_scopes: scopesText
					.split(/\s+/)
					.map((s) => s.trim())
					.filter(Boolean),
				require_pkce: requirePkce
			});
			if (res.client_secret) {
				issuedSecret = { clientId: res.client_id, secret: res.client_secret };
			}
			await loadAdmin();
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to register OIDC client';
		} finally {
			creatingClient = false;
		}
	}

	async function handleCreateScimUser(event: SubmitEvent) {
		event.preventDefault();
		creatingUser = true;
		error = null;
		try {
			await createScimUser(scimEmail.trim(), scimPassword);
			scimEmail = '';
			scimPassword = '';
			await loadAdmin();
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to provision SCIM user';
		} finally {
			creatingUser = false;
		}
	}

	async function handleDeleteUser(id: string) {
		try {
			await deleteScimUser(id);
			await loadAdmin();
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to deactivate user';
		}
	}

	function splitList(raw: string): string[] {
		return raw
			.split(',')
			.map((s) => s.trim())
			.filter(Boolean);
	}

	async function handleCreateProxyApp(event: SubmitEvent) {
		event.preventDefault();
		creatingProxy = true;
		error = null;
		try {
			await createProxyApp({
				slug: proxySlug.trim().toLowerCase(),
				name: proxyName.trim(),
				external_host: proxyHost.trim().toLowerCase(),
				path_prefix: proxyPrefix.trim() || '/',
				app_id: proxyAppId.trim() || null,
				required_roles: splitList(proxyRoles),
				required_groups: splitList(proxyGroups),
				skip_paths: splitList(proxySkipPaths),
				upstream_url: proxyUpstreamUrl.trim(),
				enabled: true,
				allow_bots: proxyAllowBots
			});
			await loadAdmin();
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to register protected site';
		} finally {
			creatingProxy = false;
		}
	}

	async function handleDeleteProxyApp(id: string) {
		try {
			await deleteProxyApp(id);
			await loadAdmin();
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to delete protected site';
		}
	}

	async function handleCreateEmailRule(event: SubmitEvent) {
		event.preventDefault();
		savingBot = true;
		error = null;
		try {
			await createEmailRule({
				scope: ruleScope,
				rule_kind: ruleKind,
				pattern: rulePattern.trim(),
				note: ruleNote.trim(),
				revoke_existing: ruleRevokeExisting
			});
			rulePattern = '';
			ruleNote = '';
			await loadAdmin();
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to create email rule';
		} finally {
			savingBot = false;
		}
	}

	async function handleDeleteEmailRule(id: string) {
		try {
			await deleteEmailRule(id);
			await loadAdmin();
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to remove email rule';
		}
	}

	async function handleSaveBotPolicy(event: SubmitEvent) {
		event.preventDefault();
		savingBot = true;
		error = null;
		try {
			botPolicy = await updateBotPolicy({
				...botPolicy,
				bot_forbidden_scopes: forbiddenScopesText
					.split(/[,\s]+/)
					.map((s) => s.trim().toLowerCase())
					.filter(Boolean)
			});
			forbiddenScopesText = (botPolicy.bot_forbidden_scopes ?? []).join(', ');
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to save bot policy';
		} finally {
			savingBot = false;
		}
	}

	async function handleTagUser(userId: string, kind: 'human' | 'bot' | 'service_account') {
		try {
			await setUserAccountKind(userId, kind);
			await loadAdmin();
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to update account kind';
		}
	}

	async function handleToggleClientSuspend(c: OidcClientSummary) {
		try {
			await updateOidcClientLifecycle(c.client_id, {
				suspended: !c.suspended,
				suspended_reason: !c.suspended ? 'suspended via admin console' : ''
			});
			await loadAdmin();
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to update client lifecycle';
		}
	}
</script>

<div class="space-y-8">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div>
			<h1 class="text-2xl font-bold text-[#fafaf9]">Core Admin Console</h1>
			<p class="text-sm text-[#a8a29e]">
				Live Prometheus telemetry, OIDC 1.0 client registry, and SCIM 2.0 user provisioning.
			</p>
		</div>
		<button type="button" onclick={loadAdmin} class="vs-btn-secondary text-xs">Refresh Data</button>
	</div>

	{#if error}
		<div class="rounded-lg border border-[#dc2626]/50 bg-[#dc2626]/12 px-4 py-3 text-sm text-[#fca5a5]">
			{error}
		</div>
	{/if}

	{#if metrics}
		<section class="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
			<div class="vs-card p-4">
				<div class="text-[11px] uppercase tracking-wider text-[#a8a29e]">HTTP 2xx</div>
				<div class="mt-1 text-2xl font-bold text-[#6ee7b7]">{metrics.http2xx}</div>
			</div>
			<div class="vs-card p-4">
				<div class="text-[11px] uppercase tracking-wider text-[#a8a29e]">HTTP 4xx</div>
				<div class="mt-1 text-2xl font-bold text-[#fbbf24]">{metrics.http4xx}</div>
			</div>
			<div class="vs-card p-4">
				<div class="text-[11px] uppercase tracking-wider text-[#a8a29e]">HTTP 5xx</div>
				<div class="mt-1 text-2xl font-bold text-[#fca5a5]">{metrics.http5xx}</div>
			</div>
			<div class="vs-card p-4">
				<div class="text-[11px] uppercase tracking-wider text-[#a8a29e]">Forward-Auth Allow</div>
				<div class="mt-1 text-2xl font-bold text-[#6ee7b7]">{metrics.forwardAuthAllow}</div>
			</div>
			<div class="vs-card p-4">
				<div class="text-[11px] uppercase tracking-wider text-[#a8a29e]">Forward-Auth Deny</div>
				<div class="mt-1 text-2xl font-bold text-[#fca5a5]">{metrics.forwardAuthDeny}</div>
			</div>
		</section>
	{/if}

	{#if loading}
		<div class="vs-card p-6 text-sm text-[#a8a29e]">Loading admin data...</div>
	{:else if !session}
		<div class="vs-card p-6 space-y-3">
			<p class="text-sm text-[#d6d3d1]">
				Sign in with an administrator account (or API key) to manage OIDC clients and SCIM 2.0 users.
			</p>
			<a href="{base}/login?next={encodeURIComponent(`${base}/admin`)}" class="vs-btn-primary text-sm">
				Sign In
			</a>
		</div>
	{:else}
		<section class="vs-card p-6 space-y-5">
			<div>
				<h2 class="text-lg font-semibold text-[#fde68a]">
					Protected Sites & Reverse-Proxy Outpost ({proxyApps.length})
				</h2>
				<p class="text-xs text-[#a8a29e]">
					Protect external websites via <code class="text-[#e7e5e4]">/forward-auth</code> (Traefik/Caddy/NGINX) or route live traffic through the embedded <code class="text-[#e7e5e4]">/outpost/&#123;slug&#125;</code> proxy.
				</p>
			</div>

			<form onsubmit={handleCreateProxyApp} class="grid gap-3 md:grid-cols-2">
				<input type="text" bind:value={proxySlug} placeholder="Outpost slug (e.g. grafana)" class="vs-input" required />
				<input type="text" bind:value={proxyName} placeholder="Display name" class="vs-input" required />
				<input type="text" bind:value={proxyHost} placeholder="External host (e.g. grafana.acme.test)" class="vs-input" required />
				<input type="text" bind:value={proxyPrefix} placeholder="Path prefix (default /)" class="vs-input" />
				<input type="text" bind:value={proxyUpstreamUrl} placeholder="Upstream URL for /outpost/&#123;slug&#125; (optional)" class="vs-input" />
				<input type="text" bind:value={proxyAppId} placeholder="RBAC app_id filter (optional)" class="vs-input" />
				<input type="text" bind:value={proxyRoles} placeholder="Required roles (comma separated)" class="vs-input" />
				<input type="text" bind:value={proxyGroups} placeholder="Required groups (comma separated)" class="vs-input" />
				<input type="text" bind:value={proxySkipPaths} placeholder="Skip paths (comma separated, e.g. /healthz)" class="vs-input" />
				<label class="flex items-center gap-2 text-xs text-[#d6d3d1]">
					<input type="checkbox" bind:checked={proxyAllowBots} class="accent-[#ea580c]" />
					<span>Allow bots &amp; agents (uncheck to require human principals)</span>
				</label>
				<button type="submit" disabled={creatingProxy} class="vs-btn-primary">
					{creatingProxy ? 'Registering Site...' : 'Protect Site'}
				</button>
			</form>

			{#if proxyApps.length > 0}
				<div class="overflow-x-auto">
					<table class="w-full text-left text-sm">
						<thead class="border-b border-[#292524] text-xs uppercase text-[#a8a29e]">
							<tr>
								<th class="py-2 pr-4">Site / Host</th>
								<th class="py-2 pr-4">Outpost</th>
								<th class="py-2 pr-4">Policy</th>
								<th class="py-2 pr-4">Upstream</th>
								<th class="py-2 text-right">Action</th>
							</tr>
						</thead>
						<tbody class="divide-y divide-[#292524]/70">
							{#each proxyApps as p}
								<tr>
									<td class="py-2.5 pr-4">
										<div class="font-medium text-[#fafaf9]">{p.name}</div>
										<div class="font-mono text-xs text-[#fde68a]">{p.external_host}{p.path_prefix}</div>
									</td>
									<td class="py-2.5 pr-4 font-mono text-xs text-[#d6d3d1]">/outpost/{p.slug}</td>
									<td class="py-2.5 pr-4 text-xs text-[#a8a29e]">
										{#if p.required_roles.length > 0}roles: {p.required_roles.join(', ')} {/if}
										{#if p.required_groups.length > 0}groups: {p.required_groups.join(', ')} {/if}
										{#if p.required_roles.length === 0 && p.required_groups.length === 0}any authenticated{/if}
										{#if p.allow_bots === false}
											<span class="ml-1.5 inline-flex items-center rounded bg-[#dc2626]/20 px-1.5 py-0.5 text-[10px] font-medium text-[#fca5a5]">Human-only</span>
										{/if}
									</td>
									<td class="py-2.5 pr-4 font-mono text-xs text-[#a8a29e]">{p.upstream_url || 'forward-auth only'}</td>
									<td class="py-2.5 text-right">
										<button type="button" onclick={() => handleDeleteProxyApp(p.id)} class="vs-btn-danger text-xs">
											Remove
										</button>
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
		</section>

		<section class="vs-card p-6 space-y-5">
			<div>
				<h2 class="text-lg font-semibold text-[#fde68a]">OIDC 1.0 Applications ({clients.length})</h2>
				<p class="text-xs text-[#a8a29e]">
					Register first-party apps (e.g., Vaelsgard), dashboards, or AI agent workloads (NHI <code class="text-[#e7e5e4]">client_credentials</code>).
				</p>
			</div>

			{#if issuedSecret}
				<div class="rounded-lg border border-[#10b981]/45 bg-[#10b981]/10 p-4 space-y-1.5">
					<div class="text-xs font-semibold uppercase text-[#6ee7b7]">
						Client Secret for {issuedSecret.clientId} (Copy Now — Shown Once)
					</div>
					<code class="block break-all rounded bg-[#0c0a09] p-2.5 font-mono text-xs text-[#fde68a]">
						{issuedSecret.secret}
					</code>
				</div>
			{/if}

			<form onsubmit={handleCreateClient} class="grid gap-3 md:grid-cols-2">
				<input type="text" bind:value={clientId} placeholder="client_id (e.g. vaelsgard)" class="vs-input" required />
				<input type="text" bind:value={clientName} placeholder="Display name" class="vs-input" required />
				<input type="text" bind:value={redirectUri} placeholder="Redirect URI(s), comma separated" class="vs-input" required />
				<input type="text" bind:value={scopesText} placeholder="Allowed scopes (space separated)" class="vs-input" required />
				<div class="flex items-center gap-4">
					<select bind:value={clientKind} class="vs-input">
						<option value="confidential">Confidential (client_secret)</option>
						<option value="public">Public (SPA / Mobile / PKCE)</option>
					</select>
					<label class="flex items-center gap-2 text-xs text-[#d6d3d1] whitespace-nowrap">
						<input type="checkbox" bind:checked={requirePkce} class="accent-[#dc2626]" />
						Require PKCE S256
					</label>
				</div>
				<button type="submit" disabled={creatingClient} class="vs-btn-primary">
					{creatingClient ? 'Registering...' : 'Register OIDC Client'}
				</button>
			</form>

			{#if clients.length > 0}
				<div class="overflow-x-auto">
					<table class="w-full text-left text-sm">
						<thead class="border-b border-[#292524] text-xs uppercase text-[#a8a29e]">
							<tr>
								<th class="py-2 pr-4">Client ID</th>
								<th class="py-2 pr-4">Kind</th>
								<th class="py-2 pr-4">Redirect URIs</th>
								<th class="py-2 pr-4">Scopes</th>
								<th class="py-2 text-right">Lifecycle</th>
							</tr>
						</thead>
						<tbody class="divide-y divide-[#292524]/70">
							{#each clients as c}
								<tr>
									<td class="py-2.5 pr-4 font-mono text-xs font-semibold text-[#fde68a]">
										{c.client_id}
										{#if c.suspended}
											<span class="ml-2 rounded bg-[#dc2626]/20 px-1.5 py-0.5 text-[10px] text-[#fca5a5]">suspended</span>
										{/if}
									</td>
									<td class="py-2.5 pr-4 text-xs text-[#d6d3d1]">
										{c.confidential ? 'confidential' : 'public'} · {c.client_kind ?? 'app'}
									</td>
									<td class="py-2.5 pr-4 font-mono text-xs text-[#a8a29e]">{c.redirect_uris.join(', ')}</td>
									<td class="py-2.5 pr-4 font-mono text-xs text-[#a8a29e]">{c.allowed_scopes.join(' ')}</td>
									<td class="py-2.5 text-right">
										<button
											type="button"
											onclick={() => handleToggleClientSuspend(c)}
											class="vs-btn-secondary text-xs"
										>
											{c.suspended ? 'Unsuspend' : 'Suspend'}
										</button>
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
		</section>

		<section class="vs-card p-6 space-y-5">
			<div>
				<h2 class="text-lg font-semibold text-[#fde68a]">SCIM 2.0 User Directory ({users.length})</h2>
				<p class="text-xs text-[#a8a29e]">
					Backed live by <code class="text-[#e7e5e4]">/scim/v2/Users</code> (RFC 7644). Provision or deactivate identities instantly.
				</p>
			</div>

			<form onsubmit={handleCreateScimUser} class="grid gap-3 sm:grid-cols-3">
				<input type="email" bind:value={scimEmail} placeholder="new.user@example.com" class="vs-input" required />
				<input type="password" bind:value={scimPassword} placeholder="Initial password (12+ chars)" minlength="12" class="vs-input" required />
				<button type="submit" disabled={creatingUser} class="vs-btn-primary">
					{creatingUser ? 'Provisioning...' : 'Provision User (SCIM)'}
				</button>
			</form>

			<div class="overflow-x-auto">
				<table class="w-full text-left text-sm">
					<thead class="border-b border-[#292524] text-xs uppercase text-[#a8a29e]">
						<tr>
							<th class="py-2 pr-4">Username / Email</th>
							<th class="py-2 pr-4">User ID</th>
							<th class="py-2 pr-4">Status</th>
							<th class="py-2 text-right">Action</th>
						</tr>
					</thead>
					<tbody class="divide-y divide-[#292524]/70">
						{#each users as u}
							<tr>
								<td class="py-2.5 pr-4 text-sm font-medium text-[#fafaf9]">{u.userName}</td>
								<td class="py-2.5 pr-4 font-mono text-xs text-[#a8a29e]">{u.id}</td>
								<td class="py-2.5 pr-4 text-xs">
									<span class="rounded-full px-2 py-0.5 font-medium {u.active ? 'bg-[#10b981]/15 text-[#6ee7b7]' : 'bg-[#dc2626]/15 text-[#fca5a5]'}">
										{u.active ? 'active' : 'inactive'}
									</span>
								</td>
								<td class="py-2.5 text-right">
									<button type="button" onclick={() => handleDeleteUser(u.id)} class="vs-btn-danger text-xs">
										Deactivate
									</button>
								</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		</section>

		<section class="vs-card p-6 space-y-5">
			<div>
				<h2 class="text-lg font-semibold text-[#fde68a]">Bot Accounts &amp; Email / Domain Controls</h2>
				<p class="text-xs text-[#a8a29e]">
					Known bot-inbox domains ({knownBotDomains.join(', ')}) are <strong>allowed and tagged</strong> by default. Toggle blocking or add exact email/domain rules below.
				</p>
			</div>

			<form onsubmit={handleSaveBotPolicy} class="grid gap-3 md:grid-cols-2">
				<label class="flex items-center gap-2 text-xs text-[#d6d3d1]">
					<input type="checkbox" bind:checked={botPolicy.block_known_bot_domains} class="accent-[#dc2626]" />
					Block known bot domains (e.g. mail.grokbot.com, agentmail.to)
				</label>
				<label class="flex items-center gap-2 text-xs text-[#d6d3d1]">
					<input type="checkbox" bind:checked={botPolicy.block_existing_on_login} class="accent-[#dc2626]" />
					Enforce block rules on sign-in for existing accounts
				</label>
				<label class="flex items-center gap-2 text-xs text-[#d6d3d1]">
					<input type="checkbox" bind:checked={botPolicy.restrict_bot_sensitive_actions} class="accent-[#dc2626]" />
					Restrict bot accounts &amp; agent JWTs from sensitive admin/org mutations
				</label>
				<label class="flex items-center gap-2 text-xs text-[#d6d3d1]">
					<input type="checkbox" bind:checked={botPolicy.require_client_owner} class="accent-[#dc2626]" />
					Require human owner_user_id on new bot/agent OAuth clients
				</label>
				<input
					type="number"
					min="0"
					bind:value={botPolicy.bot_rate_limit_per_min}
					placeholder="Bot rate limit req/min (0 = runtime default)"
					class="vs-input"
				/>
				<input
					type="number"
					min="0"
					bind:value={botPolicy.bot_max_token_ttl_secs}
					placeholder="Max bot token TTL secs (0 = no cap)"
					class="vs-input"
				/>
				<input
					type="text"
					bind:value={forbiddenScopesText}
					placeholder="Forbidden bot scopes (comma-separated, e.g. admin, scim)"
					class="vs-input"
				/>
				<button type="submit" disabled={savingBot} class="vs-btn-primary">
					{savingBot ? 'Saving Policy...' : 'Save Bot Policy'}
				</button>
			</form>

			<form onsubmit={handleCreateEmailRule} class="grid gap-3 md:grid-cols-3 pt-2 border-t border-[#292524]">
				<select bind:value={ruleScope} class="vs-input">
					<option value="tenant">Tenant Rule</option>
					<option value="global">Global Rule</option>
				</select>
				<select bind:value={ruleKind} class="vs-input">
					<option value="block_domain">Block Domain / *.suffix</option>
					<option value="block_email">Block Exact Email</option>
					<option value="bot_domain">Tag Custom Bot Domain</option>
				</select>
				<input
					type="text"
					bind:value={rulePattern}
					placeholder="mail.grokbot.com or *.agentmail.to"
					class="vs-input"
					required
				/>
				<input type="text" bind:value={ruleNote} placeholder="Reason / note (optional)" class="vs-input" />
				<label class="flex items-center gap-2 text-xs text-[#d6d3d1]">
					<input type="checkbox" bind:checked={ruleRevokeExisting} class="accent-[#dc2626]" />
					Revoke matching active sessions &amp; keys
				</label>
				<button type="submit" disabled={savingBot} class="vs-btn-secondary">
					Add Email Rule
				</button>
			</form>

			{#if emailRules.length > 0}
				<div class="overflow-x-auto">
					<table class="w-full text-left text-sm">
						<thead class="border-b border-[#292524] text-xs uppercase text-[#a8a29e]">
							<tr>
								<th class="py-2 pr-4">Scope</th>
								<th class="py-2 pr-4">Rule Kind</th>
								<th class="py-2 pr-4">Pattern</th>
								<th class="py-2 pr-4">Note</th>
								<th class="py-2 text-right">Action</th>
							</tr>
						</thead>
						<tbody class="divide-y divide-[#292524]/70">
							{#each emailRules as r}
								<tr>
									<td class="py-2 pr-4 text-xs text-[#d6d3d1]">{r.scope}</td>
									<td class="py-2 pr-4 font-mono text-xs text-[#fde68a]">{r.rule_kind}</td>
									<td class="py-2 pr-4 font-mono text-xs text-[#fafaf9]">{r.pattern}</td>
									<td class="py-2 pr-4 text-xs text-[#a8a29e]">{r.note}</td>
									<td class="py-2 text-right">
										<button type="button" onclick={() => handleDeleteEmailRule(r.id)} class="vs-btn-danger text-xs">
											Remove
										</button>
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}

			{#if botUsers.length > 0}
				<div class="overflow-x-auto pt-2 border-t border-[#292524]">
					<table class="w-full text-left text-sm">
						<thead class="border-b border-[#292524] text-xs uppercase text-[#a8a29e]">
							<tr>
								<th class="py-2 pr-4">Account</th>
								<th class="py-2 pr-4">Classification</th>
								<th class="py-2 pr-4">Signal / Domain</th>
								<th class="py-2 text-right">Tag</th>
							</tr>
						</thead>
						<tbody class="divide-y divide-[#292524]/70">
							{#each botUsers as bu}
								<tr>
									<td class="py-2 pr-4 text-xs font-medium text-[#fafaf9]">{bu.email}</td>
									<td class="py-2 pr-4 text-xs">
										<span class="rounded-full px-2 py-0.5 font-medium {bu.is_bot ? 'bg-[#f59e0b]/20 text-[#fde68a]' : 'bg-[#292524] text-[#d6d3d1]'}">
											{bu.account_kind}
										</span>
									</td>
									<td class="py-2 pr-4 font-mono text-xs text-[#a8a29e]">{bu.bot_signal}{bu.matched_domain ? ` (${bu.matched_domain})` : ''}</td>
									<td class="py-2 text-right space-x-2">
										<button type="button" onclick={() => handleTagUser(bu.id, bu.is_bot ? 'human' : 'bot')} class="vs-btn-secondary text-xs">
											{bu.is_bot ? 'Mark Human' : 'Tag as Bot'}
										</button>
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
		</section>
	{/if}
</div>
