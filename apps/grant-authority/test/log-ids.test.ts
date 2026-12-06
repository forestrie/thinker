/**
 * The authority's log id deploy vars are UUIDs padded on the left (ADR-0076,
 * V43): `ROOT_LOG_ID`, `AGENT_AUTH_LOG_ID` and `USER_AUTH_LOG_ID` feed the
 * register URL and the owner field of every grant it signs.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import handler, { type AuthorityEnv } from '../src/index.ts';
import { resolveLogIds } from '../src/log-ids.ts';

const ROOT = '3d7188d0-94a0-5560-965c-eaf2d1d683f0';
const AGENT = 'f72af27c-8a0a-4ff6-ae99-b48862c8954d';
const USER = '0d1f2e3c-4b5a-6978-8796-a5b4c3d2e1f0';

describe('resolveLogIds', () => {
	it('returns the three ids as canonical UUIDs', () => {
		expect(
			resolveLogIds({ ROOT_LOG_ID: ROOT, AGENT_AUTH_LOG_ID: AGENT, USER_AUTH_LOG_ID: USER })
		).toEqual({ rootLogId: ROOT, agentAuthLogId: AGENT, userAuthLogId: USER });
	});

	it('unpads a 32-byte value whose high 16 bytes are zero', () => {
		const padded = '0'.repeat(32) + AGENT.replaceAll('-', '');
		expect(
			resolveLogIds({ ROOT_LOG_ID: ROOT, AGENT_AUTH_LOG_ID: padded, USER_AUTH_LOG_ID: USER })
				.agentAuthLogId
		).toBe(AGENT);
	});

	it.each(['ROOT_LOG_ID', 'AGENT_AUTH_LOG_ID', 'USER_AUTH_LOG_ID'] as const)(
		'refuses a non-zero high half in %s',
		(name) => {
			const env = { ROOT_LOG_ID: ROOT, AGENT_AUTH_LOG_ID: AGENT, USER_AUTH_LOG_ID: USER };
			env[name] = 'ff'.repeat(16) + AGENT.replaceAll('-', '');
			expect(() => resolveLogIds(env)).toThrow(new RegExp(name));
		}
	);
});

describe('the handler reads the log id vars through resolveLogIds', () => {
	afterEach(() => {
		vi.unstubAllGlobals();
		vi.restoreAllMocks();
	});

	const env = (agentAuthLogId: string): AuthorityEnv =>
		({
			GRANT_AUTHORITY_TOKEN: 't',
			FORESTRIE_BASE_URL: 'https://lane.invalid',
			DELEGATION_COORDINATOR_URL: 'https://coordinator.invalid',
			KNOWN_SEALER_KEY: 'k',
			ROOT_LOG_ID: ROOT,
			AGENT_AUTH_LOG_ID: agentAuthLogId,
			USER_AUTH_LOG_ID: USER,
			AGENT_AUTH_GRANT_B64: 'g',
			USER_AUTH_GRANT_B64: 'g'
		}) as AuthorityEnv;

	it.each([
		['/grants/agent', { publicKeyXY: '11'.repeat(64) }],
		['/grants/user', { address: '0x' + '22'.repeat(20) }]
	])('%s is refused before any fetch when a var has a non-zero high half', async (path, body) => {
		const fetchSpy = vi.fn();
		vi.stubGlobal('fetch', fetchSpy);
		vi.spyOn(console, 'error').mockImplementation(() => {});
		const res = await handler.fetch(
			new Request(`https://authority.invalid${path}`, {
				method: 'POST',
				headers: { authorization: 'Bearer t' },
				body: JSON.stringify(body)
			}),
			env('ff'.repeat(16) + AGENT.replaceAll('-', ''))
		);
		expect(res.status).toBe(502);
		expect(((await res.json()) as { error: string }).error).toMatch(/AGENT_AUTH_LOG_ID/);
		expect(fetchSpy).not.toHaveBeenCalled();
	});
});
