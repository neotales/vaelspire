import { defineConfig } from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';

const bin = process.env.VAELSPIRE_BIN ?? path.resolve(__dirname, '../../target/debug/vaelspire');
const dbFile = '/tmp/vaelspire-ui-e2e.sqlite';
const port = 18080;
const baseURL = `http://127.0.0.1:${port}`;

function resolveExecutablePath(): string | undefined {
	if (process.env.CHROMIUM_BIN) {
		return process.env.CHROMIUM_BIN;
	}
	if (process.env.CI) {
		return undefined;
	}
	for (const candidate of ['/usr/bin/chromium-browser', '/usr/bin/chromium', '/usr/bin/google-chrome']) {
		if (fs.existsSync(candidate)) {
			return candidate;
		}
	}
	return undefined;
}

const executablePath = resolveExecutablePath();

export default defineConfig({
	testDir: './tests',
	timeout: 30_000,
	retries: 0,
	use: {
		baseURL,
		browserName: 'chromium',
		headless: true,
		launchOptions: {
			...(executablePath ? { executablePath } : {}),
			args: ['--no-sandbox', '--disable-dev-shm-usage'],
		},
	},
	webServer: {
		command: [
			`rm -f ${dbFile} ${dbFile}-wal ${dbFile}-shm`,
			`${bin} --database-url sqlite://${dbFile} --issuer-url ${baseURL} migrate`,
			`${bin} --database-url sqlite://${dbFile} --issuer-url ${baseURL} admin bootstrap --email e2e-admin@vaelspire.test --password StrongE2eAdminPassword123!`,
			`${bin} --database-url sqlite://${dbFile} --issuer-url ${baseURL} --bind 127.0.0.1:${port} --ui-mode embedded serve --insecure-http`,
		].join(' && '),
		url: `${baseURL}/readyz`,
		reuseExistingServer: false,
		timeout: 30_000,
		env: {
			APP_KEY: 'base64:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=',
			VAELSPIRE_DIGEST_KEY: '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff',
			VAELSPIRE_ALLOWED_ORIGINS: baseURL,
			VAELSPIRE_RATE_LIMIT_ENABLED: 'false',
			VAELSPIRE_ALLOW_INSECURE_UPSTREAM: 'true',
			VAELSPIRE_COOKIE_SECURE: 'false',
		},
	},
});
