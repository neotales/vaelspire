<script lang="ts">
	import { base } from '$app/paths';
	import { page } from '$app/state';
	import { onMount } from 'svelte';
	import {
		approveDeviceCode,
		getCurrentSession,
		initRuntimeRoutes,
		inspectDeviceCode,
		type SessionInfo
	} from '$lib/api';

	let session = $state<SessionInfo | null>(null);
	let loading = $state(true);
	let busy = $state(false);
	let error = $state<string | null>(null);
	let notice = $state<string | null>(null);

	let userCode = $state('');
	let sessionScoped = $state(true);
	let sessionLabel = $state('');
	let preview = $state<{
		user_code: string;
		client_id: string;
		client_name: string;
		scope: string;
		resource: string;
		status: string;
		expires_at: string;
	} | null>(null);

	onMount(async () => {
		await initRuntimeRoutes();
		userCode = page.url.searchParams.get('user_code') ?? '';
		session = await getCurrentSession().catch(() => null);
		loading = false;
		if (session && userCode.trim()) {
			await lookupCode();
		}
	});

	async function lookupCode() {
		if (!userCode.trim()) return;
		busy = true;
		error = null;
		notice = null;
		try {
			preview = await inspectDeviceCode(userCode.trim());
		} catch (e) {
			preview = null;
			error = e instanceof Error ? e.message : 'Unable to find device authorization code';
		} finally {
			busy = false;
		}
	}

	async function decide(approve: boolean) {
		if (!preview) return;
		busy = true;
		error = null;
		try {
			const res = await approveDeviceCode({
				user_code: preview.user_code,
				approve,
				session_scoped: approve && sessionScoped,
				session_label: sessionLabel.trim()
			});
			notice = approve
				? `Device code ${res.user_code} approved.`
				: `Device code ${res.user_code} denied.`;
			preview = { ...preview, status: res.status };
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to update device authorization';
		} finally {
			busy = false;
		}
	}
</script>

<div class="mx-auto max-w-lg pt-6">
	<div class="vs-card p-6 sm:p-8 space-y-6">
		<div class="space-y-1.5">
			<span class="inline-flex items-center rounded-full border border-[#d97706]/40 bg-[#d97706]/10 px-2.5 py-0.5 text-xs font-semibold text-[#fde68a]">
				RFC 8628 Device &amp; CLI Agent Login
			</span>
			<h1 class="text-2xl font-bold text-[#fafaf9]">Authorize Agent Device Code</h1>
			<p class="text-sm text-[#a8a29e]">
				Confirm the code shown in your local CLI or AI agent session before issuing an audience-bound token.
			</p>
		</div>

		{#if loading}
			<div class="text-sm text-[#a8a29e]">Checking active session...</div>
		{:else if !session}
			<div class="rounded-lg border border-[#dc2626]/40 bg-[#dc2626]/10 p-4 space-y-3">
				<p class="text-sm text-[#fca5a5]">Sign in first to authorize this CLI or agent session.</p>
				<a
					href="{base}/login?next={encodeURIComponent(page.url.pathname + page.url.search)}"
					class="vs-btn-primary text-sm"
				>
					Sign In to Continue
				</a>
			</div>
		{:else}
			<form
				onsubmit={(e) => {
					e.preventDefault();
					lookupCode();
				}}
				class="flex gap-2"
			>
				<input
					type="text"
					bind:value={userCode}
					placeholder="XXXX-XXXX"
					class="vs-input font-mono uppercase tracking-widest flex-1"
					required
				/>
				<button type="submit" disabled={busy} class="vs-btn-secondary">Look Up</button>
			</form>

			{#if error}
				<div class="rounded-lg border border-[#dc2626]/40 bg-[#dc2626]/10 p-3 text-xs text-[#fca5a5]">
					{error}
				</div>
			{/if}
			{#if notice}
				<div class="rounded-lg border border-[#10b981]/45 bg-[#10b981]/10 p-3 text-xs text-[#6ee7b7]">
					{notice}
				</div>
			{/if}

			{#if preview}
				<div class="space-y-4">
					<div class="rounded-lg border border-[#292524] bg-[#0c0a09] p-4 space-y-2 text-sm">
						<div class="flex justify-between gap-4">
							<span class="text-[#a8a29e]">Client</span>
							<span class="font-mono font-semibold text-[#fde68a]">{preview.client_name}</span>
						</div>
						<div class="flex justify-between gap-4">
							<span class="text-[#a8a29e]">Scopes</span>
							<span class="font-mono text-xs text-[#e7e5e4]">{preview.scope}</span>
						</div>
						{#if preview.resource}
							<div class="flex justify-between gap-4">
								<span class="text-[#a8a29e]">Target Resource</span>
								<span class="font-mono text-xs text-[#fde68a] truncate">{preview.resource}</span>
							</div>
						{/if}
						<div class="flex justify-between gap-4">
							<span class="text-[#a8a29e]">Status</span>
							<span class="font-mono text-xs text-[#d6d3d1]">{preview.status}</span>
						</div>
					</div>

					{#if preview.status === 'pending'}
						<label class="flex items-center gap-2 text-xs text-[#d6d3d1]">
							<input type="checkbox" bind:checked={sessionScoped} class="accent-[#dc2626]" />
							Issue revocable session-scoped agent grant
						</label>
						{#if sessionScoped}
							<input
								type="text"
								bind:value={sessionLabel}
								placeholder="Optional workspace/session label (e.g. cursor-vaelspire)"
								class="vs-input"
							/>
						{/if}
						<div class="flex items-center gap-3">
							<button type="button" disabled={busy} onclick={() => decide(true)} class="vs-btn-primary flex-1">
								Approve Device
							</button>
							<button type="button" disabled={busy} onclick={() => decide(false)} class="vs-btn-secondary">
								Deny
							</button>
						</div>
					{/if}
				</div>
			{/if}
		{/if}
	</div>
</div>
