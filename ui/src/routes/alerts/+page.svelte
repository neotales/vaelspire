<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import {
		getDiscovery,
		getMetricsRaw,
		sendTestAlert,
		type AlertTestResponse,
		type DiscoveryDoc
	} from '$lib/api';

	let discovery = $state<DiscoveryDoc | null>(null);
	let metrics = $state<Array<{ name: string; value: string }>>([]);
	let metricFilter = $state('');
	let autoRefresh = $state(false);
	let error = $state<string | null>(null);

	let severity = $state<'info' | 'warn' | 'critical'>('warn');
	let alertTitle = $state('Console verification alert');
	let alertSummary = $state('Test notification triggered from Vaelspire Web Console.');
	let sending = $state(false);
	let testResult = $state<AlertTestResponse | null>(null);
	let timer: ReturnType<typeof setInterval> | null = null;

	function parseMetrics(raw: string): Array<{ name: string; value: string }> {
		return raw
			.split('\n')
			.map((l) => l.trim())
			.filter((l) => l && !l.startsWith('#'))
			.map((l) => {
				const idx = l.lastIndexOf(' ');
				return idx > 0 ? { name: l.slice(0, idx), value: l.slice(idx + 1) } : { name: l, value: '' };
			});
	}

	async function refreshAll() {
		try {
			error = null;
			const [d, m] = await Promise.all([getDiscovery(), getMetricsRaw()]);
			discovery = d;
			metrics = parseMetrics(m);
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to load telemetry';
		}
	}

	async function handleSendTest(e: SubmitEvent) {
		e.preventDefault();
		sending = true;
		error = null;
		try {
			testResult = await sendTestAlert({
				severity,
				title: alertTitle,
				summary: alertSummary
			});
		} catch (err) {
			error = err instanceof Error ? err.message : 'Failed to dispatch test alert';
		} finally {
			sending = false;
		}
	}

	$effect(() => {
		if (timer) {
			clearInterval(timer);
			timer = null;
		}
		if (autoRefresh) {
			timer = setInterval(refreshAll, 3000);
		}
	});

	onMount(refreshAll);
	onDestroy(() => {
		if (timer) clearInterval(timer);
	});

	const filteredMetrics = $derived(
		metrics.filter((m) => !metricFilter || m.name.toLowerCase().includes(metricFilter.toLowerCase()))
	);
</script>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div>
			<h1 class="text-2xl font-bold text-[#fafaf9]">Security Alerts &amp; Live Telemetry</h1>
			<p class="mt-1 text-sm text-[#a8a29e]">
				Multi-sink alerting (<code class="text-[#fde68a]">vaelspire-alerts</code>), GDPR privacy posture, and bounded-cardinality Prometheus metrics.
			</p>
		</div>
		<div class="flex items-center gap-3">
			<label class="inline-flex items-center gap-2 text-xs text-[#d6d3d1] cursor-pointer">
				<input type="checkbox" bind:checked={autoRefresh} class="accent-[#f59e0b]" />
				Auto-refresh (3s)
			</label>
			<button type="button" onclick={refreshAll} class="vs-btn-secondary text-xs py-1.5 px-3">
				Refresh Now
			</button>
		</div>
	</div>

	{#if error}
		<div class="rounded-lg border border-[#dc2626]/50 bg-[#dc2626]/10 px-4 py-3 text-sm text-[#fca5a5]">
			{error}
		</div>
	{/if}

	<!-- Security & Privacy Posture -->
	<section class="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
		<div class="vs-card p-4">
			<div class="text-xs uppercase tracking-wider text-[#a8a29e]">Active Alert Sinks</div>
			<div class="mt-2 text-lg font-bold {discovery?.alerts?.enabled ? 'text-[#6ee7b7]' : 'text-[#fde68a]'}">
				{discovery?.alerts?.enabled ? `${discovery.alerts.sinks.length} Configured` : 'None Active'}
			</div>
			<div class="mt-1 text-xs text-[#a8a29e] truncate">
				{discovery?.alerts?.sinks?.length ? discovery.alerts.sinks.join(', ') : 'Pass --alerts-config or --alert-*-url'}
			</div>
		</div>

		<div class="vs-card p-4">
			<div class="text-xs uppercase tracking-wider text-[#a8a29e]">GDPR Log Redaction</div>
			<div class="mt-2 text-lg font-bold text-[#fde68a]">
				{discovery?.privacy?.pii_log_mode ?? 'masked'}
			</div>
			<div class="mt-1 text-xs text-[#a8a29e]">
				Audit IP: {discovery?.privacy?.audit_ip_mode ?? 'full'} · Source: {discovery?.privacy?.ip_source ?? 'direct'}
			</div>
		</div>

		<div class="vs-card p-4">
			<div class="text-xs uppercase tracking-wider text-[#a8a29e]">Session Timeout Policy</div>
			<div class="mt-2 text-lg font-bold text-[#fafaf9]">
				{discovery?.session_policy?.sliding ? 'Sliding + Ceiling' : 'Fixed Lifetime'}
			</div>
			<div class="mt-1 text-xs text-[#a8a29e]">
				Idle {discovery?.session_policy?.idle_secs ?? 86400}s · Max {discovery?.session_policy?.max_lifetime_secs ?? '∞'}s
			</div>
		</div>

		<div class="vs-card p-4">
			<div class="text-xs uppercase tracking-wider text-[#a8a29e]">WebAuthn Passkeys</div>
			<div class="mt-2 text-lg font-bold {discovery?.passkey?.enabled ? 'text-[#6ee7b7]' : 'text-[#d6d3d1]'}">
				{discovery?.passkey?.enabled ? 'Enabled' : 'Feature Off'}
			</div>
			<div class="mt-1 text-xs text-[#a8a29e] truncate">
				RP: {discovery?.passkey?.rp_id ?? 'localhost'}
			</div>
		</div>
	</section>

	<!-- Interactive Test Alert Dispatcher -->
	<section class="vs-card p-6 space-y-4">
		<div>
			<h2 class="text-lg font-semibold text-[#fde68a]">Dispatch Test Alert</h2>
			<p class="text-xs text-[#a8a29e]">
				Sends a synthetic alert to every configured sink (Webhook + HMAC-SHA256, Slack, Discord, Microsoft Teams, Gotify, ntfy, Twilio/Generic SMS, SMTP Email).
			</p>
		</div>

		<form onsubmit={handleSendTest} class="grid gap-4 md:grid-cols-4 items-end">
			<div>
				<label for="sev" class="block text-xs font-medium text-[#d6d3d1] mb-1">Severity</label>
				<select id="sev" bind:value={severity} class="vs-input w-full">
					<option value="info">Info</option>
					<option value="warn">Warn</option>
					<option value="critical">Critical</option>
				</select>
			</div>
			<div>
				<label for="atitle" class="block text-xs font-medium text-[#d6d3d1] mb-1">Title</label>
				<input id="atitle" bind:value={alertTitle} class="vs-input w-full" />
			</div>
			<div>
				<label for="asum" class="block text-xs font-medium text-[#d6d3d1] mb-1">Summary</label>
				<input id="asum" bind:value={alertSummary} class="vs-input w-full" />
			</div>
			<button type="submit" disabled={sending} class="vs-btn-primary">
				{sending ? 'Dispatching...' : 'Send Test Alert'}
			</button>
		</form>

		{#if testResult}
			<div class="rounded-lg border border-[#44403c] bg-[#0c0a09] p-4 space-y-2 text-xs">
				{#if !testResult.enabled}
					<div class="text-[#fde68a]">{testResult.message}</div>
				{:else}
					<div class="flex items-center gap-3 text-[#fafaf9] font-medium">
						<span>Succeeded: <strong class="text-[#6ee7b7]">{testResult.succeeded ?? 0}</strong></span>
						<span>Failed: <strong class="text-[#fca5a5]">{testResult.failed ?? 0}</strong></span>
					</div>
					{#if testResult.outcomes?.length}
						<div class="divide-y divide-[#292524]">
							{#each testResult.outcomes as o}
								<div class="py-1.5 flex items-center justify-between gap-2">
									<span class="font-mono text-[#e7e5e4]">{o.sink}</span>
									<span class={o.ok ? 'text-[#6ee7b7]' : 'text-[#fca5a5]'}>
										{o.ok ? `DELIVERED (${o.attempts} attempt)` : `FAILED: ${o.error ?? 'error'}`}
									</span>
								</div>
							{/each}
						</div>
					{/if}
				{/if}
			</div>
		{/if}
	</section>

	<!-- Live Prometheus Metrics Table -->
	<section class="vs-card p-6 space-y-4">
		<div class="flex flex-wrap items-center justify-between gap-3">
			<div>
				<h2 class="text-lg font-semibold text-[#fde68a]">Prometheus Counters (<code>/metrics</code>)</h2>
				<p class="text-xs text-[#a8a29e]">Bounded-cardinality operational &amp; security counters — zero PII labels.</p>
			</div>
			<input
				bind:value={metricFilter}
				placeholder="Filter metrics (e.g. forward_auth, oidc, anomaly)..."
				class="vs-input w-72 text-xs"
			/>
		</div>

		<div class="overflow-x-auto rounded-lg border border-[#292524]">
			<table class="w-full text-left text-xs">
				<thead class="bg-[#1c1917] text-[#a8a29e] uppercase tracking-wider">
					<tr>
						<th class="px-4 py-2.5">Metric Series</th>
						<th class="px-4 py-2.5 text-right">Value</th>
					</tr>
				</thead>
				<tbody class="divide-y divide-[#292524] bg-[#0c0a09]/60 font-mono">
					{#if filteredMetrics.length === 0}
						<tr>
							<td colspan="2" class="px-4 py-6 text-center text-[#78716c]">No matching metric series yet.</td>
						</tr>
					{:else}
						{#each filteredMetrics as m}
							<tr class="hover:bg-[#1c1917]/60">
								<td class="px-4 py-2 text-[#e7e5e4] break-all">{m.name}</td>
								<td class="px-4 py-2 text-right font-semibold text-[#fde68a]">{m.value}</td>
							</tr>
						{/each}
					{/if}
				</tbody>
			</table>
		</div>
	</section>
</div>
