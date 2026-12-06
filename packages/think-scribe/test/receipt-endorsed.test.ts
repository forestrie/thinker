/**
 * The offline rung under passkey custody (plan-2608-14 3.3, protocol
 * ADR-0071): the verifier resolves the leaf signer from the STATEMENT BYTES —
 * the endorsement rides inside the leaf at protected `kcwt` — never from a
 * `/receipts` export. The export-fed `resolveEndorsedSessionKey` is gone.
 *
 * A real sealed receipt needs a lane, so the receipt stage necessarily fails
 * on a stub here. The stub is a structurally valid -01 receipt of inclusion
 * whose ts-leaf-data carries the idtimestamp (ADR-0072 D1), because the window
 * is checked against THAT, not against anything the export says; these pin the
 * stages BEFORE the signature (endorsement → leaf → window) and the pure
 * input-binding chain, asserting on the check list.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { encodeInclusionReceipt, encodeTsLeafData } from '@forestrie/receipt-verify';
import * as receipt from '../src/forestrie/receipt.ts';
import {
	verifyUserLeafReceipt,
	verifyWorkReceipt,
	type WorkExport
} from '../src/forestrie/receipt.ts';
import { buildUserEnvelopeEs256, inputCommitment } from '../src/forestrie/envelope.ts';
import { buildSignedStatement } from '../src/forestrie/cose.ts';
import {
	buildWorkStatementPayload,
	newSaltHex,
	outputCommitment,
	sha256Hex
} from '../src/attestation.ts';
import type { KeyProvider } from '../src/keys/provider.ts';
import {
	INSIDE_MS,
	WINDOW,
	es256Signer,
	generateP256,
	passkeyCustody,
	type PasskeyCustody
} from './helpers/endorsed.ts';

const NONCE = 'e6f1c0d9a7b2453e8f0a1b2c3d4e5f60';
const INPUT = 'what did I actually ask?';
const OUTPUT = 'exactly this.';

const b64 = (bytes: Uint8Array) => {
	let bin = '';
	for (const b of bytes) bin += String.fromCharCode(b);
	return btoa(bin);
};

/** The snowflake idtimestamp whose time component is `unixMs`. */
function idtimestampForUnixMs(unixMs: number): bigint {
	return (BigInt(unixMs) - ((1n << 40n) - 1n)) << 24n;
}

/**
 * A structurally valid, UNSIGNED receipt of inclusion for a leaf sequenced at
 * `unixMs`: ts-leaf-data carries the idtimestamp, the proof is a lone leaf.
 * Every stage that reads the receipt's own content runs; the signature and
 * inclusion stages necessarily refuse it.
 */
function stubReceiptB64(unixMs: number): string {
	return b64(
		encodeInclusionReceipt({
			protectedHeader: new Uint8Array([0xa1, 0x01, 0x26]),
			extras: new Map(),
			proofs: [
				{ mmrIndex: 0n, path: [], tsLeafData: encodeTsLeafData(idtimestampForUnixMs(unixMs)) }
			],
			signature: new Uint8Array(64)
		})
	);
}

async function agentKeys(): Promise<{ keys: KeyProvider; publicKeyXY: Uint8Array }> {
	const pair = await generateP256();
	const publicKeyXY = (await es256Signer(pair)).xy;
	const keys = {
		epoch: () => 1,
		kid: () => publicKeyXY.slice(0, 32),
		publicKeyXY: async () => publicKeyXY,
		sign: async (bytes: Uint8Array) =>
			new Uint8Array(
				await crypto.subtle.sign(
					{ name: 'ECDSA', hash: 'SHA-256' },
					pair.privateKey,
					bytes as BufferSource
				)
			),
		signingKeyPair: async () => pair,
		rotate: async () => {
			throw new Error('not used');
		}
	} as unknown as KeyProvider;
	return { keys, publicKeyXY };
}

let custody: PasskeyCustody;
let envelope: Uint8Array;
let work: WorkExport;
let agentXY: Uint8Array;
beforeAll(async () => {
	custody = await passkeyCustody();
	envelope = await buildUserEnvelopeEs256(
		{
			inputHash: inputCommitment(NONCE, INPUT),
			sessionId: 'session-1',
			issuedAt: '2026-08-29T09:00:00.000Z',
			nonce: NONCE
		},
		custody.sessionSigner,
		{ endorsement: custody.endorsement }
	);
	const workId = await sha256Hex(envelope);
	const { keys, publicKeyXY } = await agentKeys();
	agentXY = publicKeyXY;
	const salt = newSaltHex();
	const statement = await buildSignedStatement(keys, {
		payload: buildWorkStatementPayload({
			workId,
			steps: [],
			salt,
			outputHash: outputCommitment(salt, OUTPUT),
			leafId: 'leaf-1',
			requestId: 'req-1'
		}),
		contentType: 'application/json',
		sub: `urn:thinker:work:${workId}`
	});
	work = {
		workId,
		state: 'receipted',
		envelopeB64: b64(envelope),
		input: INPUT,
		statementB64: b64(statement),
		entryId: 'a'.repeat(32),
		receiptB64: stubReceiptB64(INSIDE_MS),
		leafId: 'leaf-1',
		currentOutputText: OUTPUT,
		userLeaf: {
			state: 'receipted',
			entryId: 'a'.repeat(32),
			receiptB64: stubReceiptB64(INSIDE_MS)
		}
	};
});

const check = (
	result: { checks: Array<{ name: string; ok: boolean; detail?: string }> },
	name: string
) => result.checks.find((c) => c.name === name);

describe('the export-fed rung is gone', () => {
	it('receipt.ts no longer exports resolveEndorsedSessionKey', () => {
		expect((receipt as Record<string, unknown>).resolveEndorsedSessionKey).toBeUndefined();
	});
});

describe('input binding under passkey custody — from the statement bytes', () => {
	it('resolves the session key from the leaf’s own endorsement under the PASSKEY root', async () => {
		const result = await verifyWorkReceipt(work, agentXY, custody.rootXy);
		const binding = check(result, 'input-binding');
		expect(binding?.ok).toBe(true);
		expect(binding?.detail).toMatch(/endorsed session key/);
	});

	it('REFUSES under a different root — no fallback to verifying the leaf under that root', async () => {
		const other = await passkeyCustody();
		const result = await verifyWorkReceipt(work, agentXY, other.rootXy);
		const binding = check(result, 'input-binding');
		expect(binding?.ok).toBe(false);
		expect(binding?.detail).toMatch(/endorsement_root_mismatch/);
	});

	it('still refuses a substituted plaintext under a valid endorsement chain', async () => {
		const result = await verifyWorkReceipt(
			{ ...work, input: 'something else' },
			agentXY,
			custody.rootXy
		);
		expect(check(result, 'input-binding')?.ok).toBe(false);
	});
});

describe('user-leaf rung — verifyEndorsedLeaf over the exact registered bytes', () => {
	it('passes endorsement → leaf → window and fails only at the (unsigned stub) receipt stage', async () => {
		const result = await verifyUserLeafReceipt(work.envelopeB64!, work.userLeaf!, custody.rootXy);
		const leaf = check(result, 'user-leaf-endorsed');
		expect(leaf?.ok).toBe(false);
		expect(leaf?.detail).toMatch(/^receipt:/);
	});

	it('fails at the window stage when the receipted idtimestamp is outside the endorsement window', async () => {
		// The window is read from the receipt's ts-leaf-data (D1), so it is the
		// receipt that moves, not the export's entry id.
		const late = { ...work.userLeaf!, receiptB64: stubReceiptB64(WINDOW.exp * 1000 + 60_000) };
		const result = await verifyUserLeafReceipt(work.envelopeB64!, late, custody.rootXy);
		expect(check(result, 'user-leaf-endorsed')?.detail).toMatch(/^window: endorsement_expired/);
	});

	it('fails at the endorsement stage under the wrong root', async () => {
		const other = await passkeyCustody();
		const result = await verifyUserLeafReceipt(work.envelopeB64!, work.userLeaf!, other.rootXy);
		expect(check(result, 'user-leaf-endorsed')?.detail).toMatch(
			/^endorsement: endorsement_root_mismatch/
		);
	});

	it('a plain (4a) envelope with no endorsement takes the root-signed path, not the endorsed rung', async () => {
		const root = await es256Signer(await generateP256());
		const plain = await buildUserEnvelopeEs256(
			{ inputHash: inputCommitment(NONCE, INPUT), sessionId: 's', issuedAt: 'i', nonce: NONCE },
			root
		);
		const result = await verifyUserLeafReceipt(b64(plain), work.userLeaf!, root.xy);
		expect(check(result, 'user-leaf-endorsed')).toBeUndefined();
		expect(check(result, 'user-leaf-receipt')).toBeDefined();
	});
});
