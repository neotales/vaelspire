import { expect, test } from '@playwright/test';
import crypto from 'node:crypto';
import http from 'node:http';

function base64Url(input: Buffer | string): string {
	return Buffer.from(input).toString('base64url');
}

function getCookieValue(rawCookie: string, name: string): string {
	const part = rawCookie
		.split(';')
		.map((s) => s.trim())
		.find((s) => s.startsWith(`${name}=`));
	return part ? decodeURIComponent(part.slice(name.length + 1)) : '';
}

async function listenEphemeral(server: http.Server): Promise<number> {
	await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
	const address = server.address();
	if (!address || typeof address === 'string') {
		throw new Error('Failed to bind ephemeral HTTP server');
	}
	return address.port;
}

test('renders Obsidian Forge brand assets, favicons, and clean runtime console', async ({ page, request }) => {
	const consoleErrors: string[] = [];
	const pageErrors: string[] = [];
	page.on('console', (msg) => {
		if (msg.type() === 'error') {
			consoleErrors.push(msg.text());
		}
	});
	page.on('pageerror', (err) => {
		pageErrors.push(err.message);
	});

	await page.goto('/ui/login');
	await expect(page.getByRole('heading', { name: 'Sign in to Vaelspire' })).toBeVisible();

	const bg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
	expect(bg).toBe('rgb(12, 10, 9)');

	const logoImg = page.locator('header img[alt="Vaelspire Spire and Dragon Emblem"]').first();
	await expect(logoImg).toBeVisible();
	const loaded = await logoImg.evaluate((el) => {
		const img = el as HTMLImageElement;
		return img.complete && img.naturalWidth > 0;
	});
	expect(loaded).toBe(true);

	const pngRes = await request.get('/ui/favicon-32.png');
	expect(pngRes.status()).toBe(200);
	const icoRes = await request.get('/ui/favicon.ico');
	expect(icoRes.status()).toBe(200);

	expect(consoleErrors.filter((m) => !m.includes('401 (Unauthorized)'))).toEqual([]);
	expect(pageErrors).toEqual([]);
});

test('supports member lifecycle, API key issuance, RBAC denial, and blocks open redirects', async ({ page, browser }) => {
	const email = `member-${Date.now()}@vaelspire.test`;
	const password = 'StrongMemberPassword123!';

	await page.goto('/ui/register');
	await page.fill('#email', email);
	await page.fill('#password', password);
	await page.fill('#confirm', password);
	await page.getByRole('button', { name: 'Create Account' }).click();
	await expect(page.getByText('Account created!')).toBeVisible();

	await page.goto('/ui/login');
	await page.fill('#email', email);
	await page.fill('#password', password);
	await page.getByRole('button', { name: 'Sign In with Password' }).click();

	await page.waitForURL('**/ui/');
	await page.goto('/ui/account');
	await expect(page.getByRole('heading', { name: 'Account Security, Passkeys & GDPR' })).toBeVisible();
	await expect(page.getByText('Active Sessions (1)')).toBeVisible();
	await expect(page.getByText(/^User: /)).toBeVisible();

	await page.getByPlaceholder('Key label (e.g. vaelsgard-ci)').fill('vaelsgard-e2e-ci');
	await page.getByPlaceholder('Scopes (space separated)').fill('read:profile');
	await page.getByRole('button', { name: 'Issue API Key' }).click();
	await expect(page.locator('code').filter({ hasText: /^vael_/ }).or(page.locator('code').filter({ hasText: /_/ }))).toBeVisible();

	await page.goto('/ui/admin');
	await expect(page.getByText(/forbidden: admin role or (scim )?scope required/i)).toBeVisible();

	// Fresh context: protocol-relative open redirect in ?next= must stay on local console origin.
	const ctx2 = await browser.newContext();
	try {
		const page2 = await ctx2.newPage();
		await page2.goto('http://127.0.0.1:18080/ui/login?next=//evil.example/phish');
		await page2.fill('#email', email);
		await page2.fill('#password', password);
		await page2.getByRole('button', { name: 'Sign In with Password' }).click();
		await page2.waitForURL('http://127.0.0.1:18080/ui/**');
		expect(new URL(page2.url()).origin).toBe('http://127.0.0.1:18080');
	} finally {
		await ctx2.close();
	}
});

test('supports admin RBAC, PKCE OIDC client registration, XSS consent Deny guard, and POST authorize code flow', async ({ page }) => {
	const receivedCallbacks: Array<{ code: string; state: string }> = [];
	const cbServer = http.createServer((req, res) => {
		const u = new URL(req.url ?? '/', 'http://127.0.0.1');
		if (u.pathname === '/cb') {
			receivedCallbacks.push({
				code: u.searchParams.get('code') ?? '',
				state: u.searchParams.get('state') ?? '',
			});
			res.writeHead(200, { 'Content-Type': 'text/html' });
			res.end('<html><body><h1>Callback Accepted</h1></body></html>');
			return;
		}
		res.writeHead(404).end('not found');
	});

	const cbPort = await listenEphemeral(cbServer);
	const cbUrl = `http://127.0.0.1:${cbPort}/cb`;

	try {
		await page.goto('/ui/login');
		await page.fill('#email', 'e2e-admin@vaelspire.test');
		await page.fill('#password', 'StrongE2eAdminPassword123!');
		await page.getByRole('button', { name: 'Sign In with Password' }).click();
		await page.waitForURL('**/ui/');

		await page.goto('/ui/rbac');
		await expect(page.getByRole('heading', { name: 'Org-Wide & Per-App RBAC' })).toBeVisible();
		await page.getByPlaceholder('Role name (e.g. vault-editor)').fill('e2e-vault-auditor');
		await page.getByRole('button', { name: 'Create Role' }).click();
		await expect(page.getByText('e2e-vault-auditor').first()).toBeVisible();

		await page.goto('/ui/admin');
		await expect(page.getByRole('heading', { name: 'Core Admin Console' })).toBeVisible();
		const oidcSection = page.locator('section').filter({ hasText: 'OIDC 1.0 Applications' });
		await oidcSection.getByPlaceholder('client_id (e.g. vaelsgard)').fill('e2e-vaelsgard');
		await oidcSection.getByPlaceholder('Display name').fill('E2E Vaelsgard');
		await oidcSection.getByPlaceholder('Redirect URI(s), comma separated').fill(cbUrl);
		await oidcSection.getByPlaceholder('Allowed scopes (space separated)').fill('openid profile email');
		const pkceBox = oidcSection.getByLabel('Require PKCE S256');
		if (!(await pkceBox.isChecked())) {
			await pkceBox.check();
		}
		await oidcSection.getByRole('button', { name: 'Register OIDC Client' }).click();
		await expect(oidcSection.getByText('Client Secret for e2e-vaelsgard')).toBeVisible();

		// Deny with javascript: redirect_uri must never execute javascript: navigation.
		await page.goto('/ui/consent?client_id=e2e-vaelsgard&redirect_uri=javascript:alert(1)&state=xss-probe');
		await page.getByRole('button', { name: 'Deny' }).click();
		expect(page.url().startsWith('http://127.0.0.1:18080/')).toBe(true);

		// Approve valid PKCE S256 authorization via CSRF-protected POST /oauth2/authorize.
		const verifier = base64Url(crypto.randomBytes(32));
		const challenge = base64Url(crypto.createHash('sha256').update(verifier).digest());
		const consentUrl =
			`/ui/consent?client_id=e2e-vaelsgard` +
			`&redirect_uri=${encodeURIComponent(cbUrl)}` +
			`&scope=${encodeURIComponent('openid profile email')}` +
			`&state=e2e-consent-state` +
			`&code_challenge=${encodeURIComponent(challenge)}` +
			`&code_challenge_method=S256`;
		await page.goto(consentUrl);
		await expect(page.getByRole('heading', { name: 'Approve Application Access' })).toBeVisible();
		await page.getByRole('button', { name: 'Approve & Continue' }).click();

		await page.waitForURL(`${cbUrl}**`);
		await expect(page.getByRole('heading', { name: 'Callback Accepted' })).toBeVisible();
		expect(receivedCallbacks.length).toBe(1);
		expect(receivedCallbacks[0].state).toBe('e2e-consent-state');
		expect(receivedCallbacks[0].code.length).toBeGreaterThan(10);
	} finally {
		await new Promise<void>((resolve) => cbServer.close(() => resolve()));
	}
});

test('completes full upstream OIDC SSO browser flow against local Ed25519 mock IdP', async ({ page, browser }) => {
	const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
	const pubJwk = publicKey.export({ format: 'jwk' }) as Record<string, unknown>;
	pubJwk.kid = 'mock-ed25519-1';
	pubJwk.alg = 'EdDSA';
	pubJwk.use = 'sig';

	let expectedTxtToken = '';
	let mockBaseUrl = '';
	const pendingCodes = new Map<string, { nonce: string }>();

	const mockIdp = http.createServer(async (req, res) => {
		const u = new URL(req.url ?? '/', mockBaseUrl || 'http://127.0.0.1');
		if (u.pathname === '/doh') {
			res.writeHead(200, { 'Content-Type': 'application/dns-json' });
			res.end(
				JSON.stringify({
					Status: 0,
					Answer: [{ type: 16, data: `"${expectedTxtToken}"` }],
				}),
			);
			return;
		}
		if (u.pathname === '/.well-known/openid-configuration') {
			res.writeHead(200, { 'Content-Type': 'application/json' });
			res.end(
				JSON.stringify({
					issuer: mockBaseUrl,
					authorization_endpoint: `${mockBaseUrl}/authorize`,
					token_endpoint: `${mockBaseUrl}/token`,
					userinfo_endpoint: `${mockBaseUrl}/userinfo`,
					jwks_uri: `${mockBaseUrl}/jwks.json`,
				}),
			);
			return;
		}
		if (u.pathname === '/jwks.json') {
			res.writeHead(200, { 'Content-Type': 'application/json' });
			res.end(JSON.stringify({ keys: [pubJwk] }));
			return;
		}
		if (u.pathname === '/authorize') {
			const redirectUri = u.searchParams.get('redirect_uri') ?? '';
			const state = u.searchParams.get('state') ?? '';
			const nonce = u.searchParams.get('nonce') ?? '';
			const code = base64Url(crypto.randomBytes(16));
			pendingCodes.set(code, { nonce });
			const loc = new URL(redirectUri);
			loc.searchParams.set('code', code);
			loc.searchParams.set('state', state);
			res.writeHead(302, { Location: loc.toString() });
			res.end();
			return;
		}
		if (u.pathname === '/token' && req.method === 'POST') {
			const chunks: Buffer[] = [];
			for await (const c of req) chunks.push(Buffer.from(c));
			const body = Buffer.concat(chunks).toString('utf8');
			const form = new URLSearchParams(body);
			const code = form.get('code') ?? '';
			const rec = pendingCodes.get(code);
			pendingCodes.delete(code);
			if (!rec) {
				res.writeHead(400, { 'Content-Type': 'application/json' });
				res.end(JSON.stringify({ error: 'invalid_grant' }));
				return;
			}
			const now = Math.floor(Date.now() / 1000);
			const hdr = base64Url(JSON.stringify({ alg: 'EdDSA', typ: 'JWT', kid: 'mock-ed25519-1' }));
			const pay = base64Url(
				JSON.stringify({
					iss: mockBaseUrl,
					sub: 'mock-sso-sub-1',
					aud: 'vaelspire-sp',
					nonce: rec.nonce,
					iat: now,
					exp: now + 300,
					email: 'sso-e2e@forge.test',
					email_verified: true,
				}),
			);
			const signingInput = `${hdr}.${pay}`;
			const sig = base64Url(crypto.sign(null, Buffer.from(signingInput), privateKey));
			res.writeHead(200, { 'Content-Type': 'application/json' });
			res.end(
				JSON.stringify({
					access_token: 'mock-upstream-access-token',
					token_type: 'Bearer',
					id_token: `${signingInput}.${sig}`,
				}),
			);
			return;
		}
		if (u.pathname === '/userinfo') {
			res.writeHead(200, { 'Content-Type': 'application/json' });
			res.end(
				JSON.stringify({
					sub: 'mock-sso-sub-1',
					email: 'sso-e2e@forge.test',
					email_verified: true,
				}),
			);
			return;
		}
		res.writeHead(404).end('not found');
	});

	const mockPort = await listenEphemeral(mockIdp);
	mockBaseUrl = `http://127.0.0.1:${mockPort}`;

	try {
		// Sign in as admin to configure verified domain + upstream OIDC IdP.
		await page.goto('/ui/login');
		await page.fill('#email', 'e2e-admin@vaelspire.test');
		await page.fill('#password', 'StrongE2eAdminPassword123!');
		await page.getByRole('button', { name: 'Sign In with Password' }).click();
		await page.waitForURL('**/ui/');

		await page.goto('/ui/org');
		await expect(page.getByRole('heading', { name: 'Self-Service Organization SSO & Domain Portal' })).toBeVisible();

		await page.getByPlaceholder('acme.com').fill('forge.test');
		await page.getByRole('button', { name: 'Add Domain' }).click();
		const txtLine = page.getByText(/TXT _vaelspire-verification\.forge\.test|TXT _vaelspire-verify\.forge\.test/).first();
		await expect(txtLine).toBeVisible();

		// Extract token and trigger live DoH verification pointing at mock /doh endpoint.
		const domRes = await page.request.get('/org/portal/domains');
		expect(domRes.status()).toBe(200);
		const domList = (await domRes.json()) as { domains: Array<{ id: string; domain: string; verification_token: string }> };
		const forgeDom = domList.domains.find((d) => d.domain === 'forge.test');
		if (!forgeDom) {
			throw new Error('forge.test domain not found after Add Domain');
		}
		expectedTxtToken = forgeDom.verification_token;

		const cookies = await page.context().cookies();
		const csrf = cookies.find((c) => c.name === 'neotales.csrf')?.value ?? '';
		const verifyRes = await page.request.post(`/org/portal/domains/${forgeDom.id}/verify`, {
			headers: {
				'x-csrf-token': csrf,
				origin: 'http://127.0.0.1:18080',
			},
			data: {
				live_dns: true,
				doh_url: `${mockBaseUrl}/doh`,
			},
		});
		expect(verifyRes.status()).toBe(200);

		await page.reload();
		await expect(page.getByText('verified', { exact: true }).first()).toBeVisible();

		await page.getByPlaceholder('Display name (e.g. Okta Prod)').fill('Mock Forge OIDC');
		await page.getByPlaceholder('https://tenant.okta.com').fill(mockBaseUrl);
		await page.getByPlaceholder('OIDC Client ID').fill('vaelspire-sp');
		await page.getByPlaceholder('OIDC Client Secret').fill('sp-secret');
		const hrdBox = page.getByLabel('Enable for Home Realm Discovery');
		if (!(await hrdBox.isChecked())) {
			await hrdBox.check();
		}
		await page.getByRole('button', { name: 'Register Upstream IdP' }).click();
		await expect(page.getByText('Upstream IdP registered.')).toBeVisible();

		// Open fresh unauthenticated browser context to test real SSO redirect flow via HRD.
		const ssoContext = await browser.newContext();
		try {
			const ssoPage = await ssoContext.newPage();
			await ssoPage.goto('/ui/login');
			await ssoPage.fill('#email', 'sso-e2e@forge.test');
			await ssoPage.locator('#email').blur();

			const ssoBtn = ssoPage.locator('a[href*="/auth/sso/"]').first();
			await expect(ssoBtn).toBeVisible();
			await expect(ssoBtn).toContainText('Continue with Mock Forge OIDC');

			await ssoBtn.click();
			await ssoPage.waitForURL('http://127.0.0.1:18080/auth/sso/**/callback**');
			const bodyText = await ssoPage.evaluate(() => document.body.innerText);
			const payload = JSON.parse(bodyText) as {
				status: string;
				user_id: string;
				email: string;
				jit_provisioned: boolean;
			};
			expect(payload.status).toBe('authenticated');
			expect(payload.email).toBe('sso-e2e@forge.test');
			expect(payload.jit_provisioned).toBe(true);

			// Session cookie issued by callback must authenticate /ui/account directly.
			await ssoPage.goto('/ui/account');
			await expect(ssoPage.getByRole('heading', { name: 'Account Security, Passkeys & GDPR' })).toBeVisible();
			await expect(ssoPage.getByText(`User: ${payload.user_id}`)).toBeVisible();
			await expect(ssoPage.getByText('Active Sessions (1)')).toBeVisible();

			// Verify set-cookie helper keeps TypeScript clean even if unused above.
			void getCookieValue('', '');
		} finally {
			await ssoContext.close();
		}
	} finally {
		await new Promise<void>((resolve) => mockIdp.close(() => resolve()));
	}
});
