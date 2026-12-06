import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { PasskeyRoot } from './passkey.ts';

/**
 * `exp` is NumericDate seconds, the clock is milliseconds: ensureEndorsement
 * is where the two meet. A dropped `* 1000` would make every cached
 * endorsement look lapsed (a passkey gesture on every turn); a wrong factor
 * the other way would keep a lapsed token cached after canopy refuses it.
 */

const NOW_MS = 1_790_000_000_000;
const NOW_S = NOW_MS / 1000;
const SESSION_XY = new Uint8Array(64).fill(7);
const SESSION_HEX = '07'.repeat(64);

/** A just-enough IndexedDB: one object store, requests that succeed on a microtask. */
function fakeIndexedDb(records: Map<string, unknown>) {
	const request = (run: () => unknown) => {
		const req: { result?: unknown; onsuccess?: () => void; onerror?: () => void } = {};
		queueMicrotask(() => {
			req.result = run();
			req.onsuccess?.();
		});
		return req;
	};
	const db = {
		close: () => {},
		createObjectStore: () => {},
		transaction: () => ({
			objectStore: () => ({
				get: (key: string) => request(() => records.get(key)),
				put: (value: unknown, key: string) => request(() => records.set(key, value)),
				delete: (key: string) => request(() => records.delete(key))
			})
		})
	};
	return {
		open: () => {
			const req: { result: typeof db; onupgradeneeded?: () => void; onsuccess?: () => void } = {
				result: db
			};
			queueMicrotask(() => req.onsuccess?.());
			return req;
		}
	};
}

let records: Map<string, unknown>;

function seed(exp: number) {
	records.set('current', {
		credentialId: new ArrayBuffer(8),
		publicKeyXY: new Uint8Array(64).fill(1),
		endorsementB64: btoa('cached-token'),
		endorsedSessionXYHex: SESSION_HEX,
		endorsementNbf: exp - 7 * 24 * 3600,
		endorsementExp: exp
	});
}

function rootWithAssertionSpy() {
	const root = new PasskeyRoot({ now: () => NOW_MS });
	const getAssertion = vi.spyOn(root, 'getAssertion').mockResolvedValue({
		authenticatorData: new Uint8Array(37),
		clientDataJSON: new Uint8Array([123, 125]),
		signature: new Uint8Array(64)
	});
	return { root, getAssertion };
}

beforeEach(() => {
	records = new Map();
	vi.stubGlobal('indexedDB', fakeIndexedDb(records));
});
afterEach(() => {
	vi.unstubAllGlobals();
});

describe('PasskeyRoot.ensureEndorsement: the seconds window against the millisecond clock', () => {
	it('returns the cached endorsement, with no gesture, while days of runway remain', async () => {
		seed(NOW_S + 3 * 24 * 3600);
		const { root, getAssertion } = rootWithAssertionSpy();
		const current = await root.ensureEndorsement(SESSION_XY);
		expect(getAssertion).not.toHaveBeenCalled();
		expect(current.endorsementB64).toBe(btoa('cached-token'));
	});

	it('re-endorses with a gesture once under a day remains', async () => {
		seed(NOW_S + 3600);
		const { root, getAssertion } = rootWithAssertionSpy();
		const fresh = await root.ensureEndorsement(SESSION_XY);
		expect(getAssertion).toHaveBeenCalledOnce();
		expect(fresh.exp).toBeGreaterThan(NOW_S + 3 * 24 * 3600);
	});
});
