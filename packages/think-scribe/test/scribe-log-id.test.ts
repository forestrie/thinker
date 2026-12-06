/**
 * `FORESTRIE_ROOT_LOG_ID` feeds the register URL, so it follows ADR-0076: a
 * UUID padded on the left, a non-zero high half refused. `parseLogIdVar` has
 * its own tests; this one pins that the Scribe actually runs the var through
 * it before anything is sent.
 *
 * The Think base class lives behind `cloudflare:workers`, which Node cannot
 * load, so it is stubbed to the `env` and the `onMessage` hook Scribe's constructor touches.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('@cloudflare/think', () => ({
	Think: class {
		env: unknown;
		constructor(_ctx: unknown, env: unknown) {
			this.env = env;
		}
		onMessage() {}
	}
}));
vi.mock('agents', () => ({ getAgentByName: vi.fn() }));

const UUID = '3d7188d0-94a0-5560-965c-eaf2d1d683f0';

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('Scribe: FORESTRIE_ROOT_LOG_ID', () => {
	it('refuses a non-zero high half before any request is made', async () => {
		const fetchSpy = vi.fn();
		vi.stubGlobal('fetch', fetchSpy);
		const { Scribe } = await import('../src/scribe.ts');
		const env = {
			FORESTRIE_BASE_URL: 'https://api-a.example.test',
			FORESTRIE_ROOT_LOG_ID: 'ff'.repeat(16) + UUID.replaceAll('-', '')
		};
		const scribe = new (
			Scribe as unknown as new (ctx: unknown, env: unknown) => InstanceType<typeof Scribe>
		)({}, env);
		await expect(
			scribe.signAndRegister(new Uint8Array([1]), 'application/json', 'urn:test')
		).rejects.toThrow(/FORESTRIE_ROOT_LOG_ID/);
		expect(fetchSpy).not.toHaveBeenCalled();
	});
});
