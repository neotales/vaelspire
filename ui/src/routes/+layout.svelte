<script lang="ts">
	import '../app.css';
	import { base } from '$app/paths';
	import { page } from '$app/state';
	import { onMount } from 'svelte';
	import {
		getCurrentSession,
		initRuntimeRoutes,
		isSafeRelativePath,
		signOut,
		type RuntimeRoutes,
		type SessionInfo
	} from '$lib/api';

	let { children } = $props();
	let session = $state<SessionInfo | null>(null);
	let loaded = $state(false);
	let mobileNavOpen = $state(false);
	let routes = $state<RuntimeRoutes>({ authPrefix: '', apiPrefix: '', oidcPrefix: '' });

	function normalizePath(pathname: string): string {
		return pathname.length > 1 && pathname.endsWith('/') ? pathname.slice(0, -1) : pathname;
	}

	const isPublicRoute = $derived.by(() => {
		const p = normalizePath(page.url.pathname);
		return p === `${base}/login` || p === `${base}/register`;
	});

	async function refreshSession() {
		routes = await initRuntimeRoutes();
		session = await getCurrentSession().catch(() => null);
		loaded = true;
	}

	onMount(() => {
		refreshSession();
	});

	$effect(() => {
		if (!loaded) return;
		if (!session && !isPublicRoute) {
			const target = `${page.url.pathname}${page.url.search}`;
			const nextParam = target && target !== `${base}/` ? `?next=${encodeURIComponent(target)}` : '';
			window.location.replace(`${base}/login${nextParam}`);
		} else if (session && isPublicRoute) {
			const next = page.url.searchParams.get('next');
			if (isSafeRelativePath(next)) {
				window.location.replace(next);
			} else {
				window.location.replace(`${base}/`);
			}
		}
	});

	async function handleSignOut() {
		await signOut().catch(() => {});
		session = null;
		mobileNavOpen = false;
		window.location.replace(`${base}/login`);
	}

	const navItems = [
		{ href: `${base}/`, label: 'Overview' },
		{ href: `${base}/account`, label: 'Account' },
		{ href: `${base}/admin`, label: 'Admin' },
		{ href: `${base}/org`, label: 'Org SSO' },
		{ href: `${base}/rbac`, label: 'RBAC' },
		{ href: `${base}/alerts`, label: 'Alerts & Metrics' },
		{ href: `${base}/consent`, label: 'Consent' }
	];
</script>

<div class="min-h-screen flex flex-col">
	<header class="sticky top-0 z-30 border-b border-[#292524] bg-[#0c0a09]/92 backdrop-blur-md">
		<div class="mx-auto flex max-w-6xl items-center justify-between px-4 py-3 sm:px-6">
			<a href={session ? `${base}/` : `${base}/login`} class="flex items-center gap-3 group">
				<img
					src="{base}/logo-256.png"
					alt="Vaelspire Spire and Dragon Emblem"
					class="h-9 w-9 shrink-0 object-contain drop-shadow"
					width="36"
					height="36"
				/>
				<div class="flex flex-col leading-tight">
					<span class="text-base font-bold tracking-tight text-[#fafaf9] group-hover:text-[#fde68a] transition-colors">
						Vaelspire
					</span>
					<span class="text-[11px] font-medium text-[#a8a29e]">
						Core Console · <span class="text-[#c084fc]">by Neotales</span>
					</span>
				</div>
			</a>

			{#if loaded && session}
				<nav class="hidden lg:flex items-center gap-1">
					{#each navItems as item}
						{@const active = page.url.pathname === item.href || (item.href !== `${base}/` && page.url.pathname.startsWith(item.href))}
						<a
							href={item.href}
							class="rounded-md px-3 py-1.5 text-sm font-medium transition-colors {active
								? 'bg-[#dc2626]/20 text-[#fde68a] border border-[#dc2626]/40'
								: 'text-[#d6d3d1] hover:text-[#fde68a] hover:bg-[#1c1917]'}"
						>
							{item.label}
						</a>
					{/each}
				</nav>
			{/if}

			<div class="flex items-center gap-2">
				{#if loaded && session}
					<span class="hidden sm:inline-flex items-center gap-1.5 rounded-full border border-[#10b981]/35 bg-[#10b981]/10 px-2.5 py-1 text-xs font-medium text-[#6ee7b7]">
						<span class="h-1.5 w-1.5 rounded-full bg-[#10b981]"></span>
						Signed In
					</span>
					<button type="button" onclick={handleSignOut} class="vs-btn-secondary text-xs py-1.5 px-3">
						Sign Out
					</button>
					<button
						type="button"
						onclick={() => (mobileNavOpen = !mobileNavOpen)}
						class="lg:hidden vs-btn-secondary text-xs py-1.5 px-2.5"
						aria-label="Toggle navigation"
					>
						{mobileNavOpen ? 'Close' : 'Menu'}
					</button>
				{:else if loaded}
					<a href="{base}/login" class="vs-btn-secondary text-xs py-1.5 px-3">Sign In</a>
					<a href="{base}/register" class="vs-btn-primary text-xs py-1.5 px-3">Create Account</a>
				{/if}
			</div>
		</div>

		{#if loaded && session && mobileNavOpen}
			<nav class="lg:hidden border-t border-[#292524] bg-[#141110] px-4 py-3 flex flex-wrap gap-2">
				{#each navItems as item}
					{@const active = page.url.pathname === item.href || (item.href !== `${base}/` && page.url.pathname.startsWith(item.href))}
					<a
						href={item.href}
						onclick={() => (mobileNavOpen = false)}
						class="rounded-md px-3 py-1.5 text-xs font-medium {active
							? 'bg-[#dc2626]/20 text-[#fde68a] border border-[#dc2626]/40'
							: 'text-[#d6d3d1] bg-[#1c1917]'}"
					>
						{item.label}
					</a>
				{/each}
			</nav>
		{/if}
	</header>

	<main class="mx-auto w-full max-w-6xl flex-1 px-4 py-8 sm:px-6">
		{#if !loaded}
			<div class="mx-auto max-w-sm pt-20 text-center space-y-3">
				<div class="mx-auto h-8 w-8 rounded-full border-2 border-[#f59e0b] border-t-transparent animate-spin"></div>
				<p class="text-xs uppercase tracking-widest text-[#a8a29e]">Verifying session…</p>
			</div>
		{:else if session || isPublicRoute}
			{@render children()}
		{:else}
			<div class="mx-auto max-w-sm pt-20 text-center space-y-3">
				<p class="text-sm text-[#d6d3d1]">Authentication required. Redirecting to sign in…</p>
				<a href="{base}/login" class="vs-btn-primary inline-block text-xs">Go to Sign In</a>
			</div>
		{/if}
	</main>

	<footer class="border-t border-[#292524] bg-[#0c0a09]/80 py-5 text-xs text-[#a8a29e]">
		<div class="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-4 sm:px-6">
			<div>
				<strong class="text-[#e7e5e4]">Vaelspire</strong> — MIT Open-Core Rust Identity &amp; Auth Platform.
			</div>
			{#if loaded && session}
				<div class="flex flex-wrap items-center gap-4">
					<a href={`${routes.oidcPrefix}/.well-known/openid-configuration`} target="_blank" class="hover:text-[#fde68a]">OIDC Discovery</a>
					<a href={`${routes.oidcPrefix}/.well-known/jwks.json`} target="_blank" class="hover:text-[#fde68a]">JWKS</a>
					<a href={`${routes.apiPrefix}/saml/metadata`} target="_blank" class="hover:text-[#fde68a]">SAML Metadata</a>
					<a href={`${routes.apiPrefix}/metrics`} target="_blank" class="hover:text-[#fde68a]">Metrics</a>
				</div>
			{/if}
		</div>
	</footer>
</div>
