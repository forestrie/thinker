/**
 * Receipts are checked against the entry-digest of the entry (protocol
 * ADR-0072 D2): SHA-256 of `d2 84 ‖ protected ‖ a0 ‖ payload ‖ signature`, the
 * unprotected header replaced by the empty map. Thinker used to hash the whole
 * COSE Sign1 (`SHA-256(envelope)`) and read the idtimestamp from the export;
 * a receipt that was valid then is not valid now, and one that is valid now
 * does not depend on either. These tests run the WHOLE check on real signed
 * receipts (helpers/receipts.ts), not only the stages before the signature.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { encodeCborDeterministic } from '@forestrie/encoding';
import { buildDelegationCertificateKs256 } from '@forestrie/delegation-cose';
import { statementEntryDigest } from '@forestrie/receipt-verify';
import { buildSignedStatement } from '../src/forestrie/cose.ts';
import {
	buildUserEnvelope,
	buildUserEnvelopeEs256,
	inputCommitment
} from '../src/forestrie/envelope.ts';
import { cborDecode, cborEncode } from '../src/forestrie/cbor.ts';
import {
	verifyUserLeafReceipt,
	verifyWorkReceipt,
	type WorkExport
} from '../src/forestrie/receipt.ts';
import {
	buildWorkStatementPayload,
	newSaltHex,
	outputCommitment,
	sha256Hex
} from '../src/attestation.ts';
import type { KeyProvider } from '../src/keys/provider.ts';
import { INSIDE_MS, WINDOW, exportXy, generateP256, passkeyCustody } from './helpers/endorsed.ts';
import type { PasskeyCustody } from './helpers/endorsed.ts';
import { signedReceipt } from './helpers/receipts.ts';

const NONCE = 'e6f1c0d9a7b2453e8f0a1b2c3d4e5f60';
const INPUT = 'what did I actually ask?';
const OUTPUT = 'exactly this.';

const b64 = (bytes: Uint8Array) => {
	let bin = '';
	for (const b of bytes) bin += String.fromCharCode(b);
	return btoa(bin);
};
const sha256 = async (bytes: Uint8Array) =>
	new Uint8Array(await crypto.subtle.digest('SHA-256', bytes as BufferSource));

/** Add junk to the unprotected header: a transparent statement's receipts, say. */
function withUnprotected(entry: Uint8Array, labels: [number, unknown][]): Uint8Array {
	const decoded = cborDecode(entry) as unknown[];
	return cborEncode([decoded[0], new Map(labels), decoded[2], decoded[3]] as never);
}

let agent: CryptoKeyPair;
let agentXY: Uint8Array;
let custody: PasskeyCustody;
let envelope: Uint8Array;
let statement: Uint8Array;
let work: WorkExport;

beforeAll(async () => {
	agent = await generateP256();
	agentXY = await exportXy(agent.publicKey);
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
	const keys = {
		epoch: () => 1,
		kid: () => agentXY.slice(0, 32),
		publicKeyXY: async () => agentXY,
		sign: async (bytes: Uint8Array) =>
			new Uint8Array(
				await crypto.subtle.sign(
					{ name: 'ECDSA', hash: 'SHA-256' },
					agent.privateKey,
					bytes as BufferSource
				)
			),
		signingKeyPair: async () => agent,
		rotate: async () => {
			throw new Error('not used');
		}
	} as unknown as KeyProvider;
	const workId = await sha256Hex(envelope);
	const salt = newSaltHex();
	statement = await buildSignedStatement(keys, {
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
		// No entryId: the idtimestamp is the receipt's, not the export's (D1).
		receiptB64: b64(await signedReceipt(await statementEntryDigest(statement), agent, INSIDE_MS)),
		leafId: 'leaf-1',
		currentOutputText: OUTPUT
	};
});

const check = (r: { checks: { name: string; ok: boolean; detail?: string }[] }, name: string) =>
	r.checks.find((c) => c.name === name);

describe('the work statement’s receipt', () => {
	it('verifies against the entry-digest, with no entry id in the export', async () => {
		const result = await verifyWorkReceipt(work, agentXY, custody.rootXy);
		expect(check(result, 'receipt')).toMatchObject({ ok: true });
		expect(result.checks.filter((c) => !c.ok)).toEqual([]);
		expect(result.ok).toBe(true);
	});

	it('never names the export’s unchecked entryId as the verified entry', async () => {
		const forged = 'f'.repeat(32);
		const result = await verifyWorkReceipt({ ...work, entryId: forged }, agentXY, custody.rootXy);
		expect(check(result, 'receipt')?.ok).toBe(true);
		expect(check(result, 'receipt')?.detail).not.toContain(forged);
		expect(check(result, 'receipt')?.detail).toMatch(/mmr index \d+/);
	});

	it('does not verify against SHA-256(statement), the -00 leaf the hand-rolled rung computed', async () => {
		const stale = await signedReceipt(await sha256(statement), agent, INSIDE_MS);
		const result = await verifyWorkReceipt({ ...work, receiptB64: b64(stale) }, agentXY);
		expect(check(result, 'receipt')?.ok).toBe(false);
		expect(check(result, 'receipt')?.detail).toMatch(/^signature: signature_invalid/);
	});

	it('is unchanged by the unprotected header: receipts attached at 394 give the same entry-digest', async () => {
		const transparent = withUnprotected(statement, [[394, [new Uint8Array([1, 2, 3])]]]);
		expect(await statementEntryDigest(transparent)).toEqual(await statementEntryDigest(statement));
		const result = await verifyWorkReceipt({ ...work, statementB64: b64(transparent) }, agentXY);
		expect(check(result, 'receipt')?.ok).toBe(true);
	});

	it('fails when the statement bytes differ from the ones receipted', async () => {
		const other = new Uint8Array(statement);
		other[other.length - 1]! ^= 1; // flip a signature bit
		const result = await verifyWorkReceipt({ ...work, statementB64: b64(other) }, agentXY);
		expect(check(result, 'receipt')?.ok).toBe(false);
	});
});

describe('the endorsed user leaf, end to end', () => {
	// Under passkey custody the log is the passkey's: its root signs the seal.
	let userLeaf: { state: string; receiptB64: string };
	beforeAll(async () => {
		userLeaf = {
			state: 'receipted',
			receiptB64: b64(
				await signedReceipt(await statementEntryDigest(envelope), custody.root, INSIDE_MS)
			)
		};
	});

	it('verifies root → kcwt endorsement → session key → leaf → window → inclusion', async () => {
		const result = await verifyUserLeafReceipt(b64(envelope), userLeaf, custody.rootXy);
		expect(check(result, 'user-leaf-endorsed')).toMatchObject({ ok: true });
		expect(check(result, 'user-leaf-endorsed')?.detail).toMatch(/inside \[/);
	});

	it('is refused when the receipt was sealed outside the endorsement window', async () => {
		const late = {
			...userLeaf,
			receiptB64: b64(
				await signedReceipt(
					await statementEntryDigest(envelope),
					custody.root,
					WINDOW.exp * 1000 + 1
				)
			)
		};
		const result = await verifyUserLeafReceipt(b64(envelope), late, custody.rootXy);
		expect(check(result, 'user-leaf-endorsed')?.detail).toMatch(/^window: endorsement_expired/);
	});

	it('is refused when the entry carries a different endorsement than the one receipted', async () => {
		// A different valid endorsement of the same key changes the protected
		// header, so the entry-digest, so the leaf: inclusion cannot hold.
		const { buildEndorsement } = await import('./helpers/endorsed.ts');
		const other = await buildEndorsement(custody.root, custody.sessionSigner.xy, {
			nbf: WINDOW.nbf + 1,
			exp: WINDOW.exp
		});
		const swapped = await buildUserEnvelopeEs256(
			{
				inputHash: inputCommitment(NONCE, INPUT),
				sessionId: 'session-1',
				issuedAt: '2026-08-29T09:00:00.000Z',
				nonce: NONCE
			},
			custody.sessionSigner,
			{ endorsement: other }
		);
		const result = await verifyUserLeafReceipt(b64(swapped), userLeaf, custody.rootXy);
		expect(check(result, 'user-leaf-endorsed')?.ok).toBe(false);
		expect(check(result, 'user-leaf-endorsed')?.detail).toMatch(/^receipt:/);
	});
});

describe('the plain ES256 user leaf (4a custody)', () => {
	it('verifies under the root key through the same receipt-verify call', async () => {
		const root = await generateP256();
		const rootXy = await exportXy(root.publicKey);
		const signer = {
			publicKeyXY: () => Promise.resolve(rootXy),
			sign: async (bytes: Uint8Array) =>
				new Uint8Array(
					await crypto.subtle.sign(
						{ name: 'ECDSA', hash: 'SHA-256' },
						root.privateKey,
						bytes as BufferSource
					)
				)
		};
		const plain = await buildUserEnvelopeEs256(
			{ inputHash: inputCommitment(NONCE, INPUT), sessionId: 's', issuedAt: 'i', nonce: NONCE },
			signer
		);
		const receiptB64 = b64(await signedReceipt(await statementEntryDigest(plain), root, INSIDE_MS));
		const result = await verifyUserLeafReceipt(
			b64(plain),
			{ state: 'receipted', receiptB64 },
			rootXy
		);
		expect(check(result, 'user-leaf-receipt')).toMatchObject({ ok: true });
	});
});

describe('the wallet-owned user leaf (KS256, delegation certificate at 1000)', () => {
	const claims = {
		inputHash: inputCommitment(NONCE, INPUT),
		sessionId: 'session-1',
		issuedAt: '2026-08-29T09:00:00.000Z',
		nonce: NONCE
	};
	const walletKey = new Uint8Array(32).fill(7);
	const addressOf = (key: Uint8Array) =>
		keccak_256(secp256k1.getPublicKey(key, false).slice(1)).slice(-20);

	/** The receipt for `entry`, sealed by `sealer` under a certificate the wallet signed. */
	async function walletReceipt(entry: Uint8Array, sealer: CryptoKeyPair): Promise<UserLeafStub> {
		const xy = await exportXy(sealer.publicKey);
		const certificate = await buildDelegationCertificateKs256(
			{
				logIdHex32: '0d1f2e3c4b5a69788796a5b4c3d2e1f0',
				mmrStart: 0n,
				mmrEnd: 1000n,
				delegatedPublicKeyCbor: encodeCborDeterministic(
					new Map<number, unknown>([
						[1, 2],
						[-1, 1],
						[-2, xy.slice(0, 32)],
						[-3, xy.slice(32)]
					])
				),
				issuedAt: Math.floor(INSIDE_MS / 1000) - 60,
				ttlSeconds: 3600
			},
			addressOf(walletKey),
			[...walletKey].map((b) => b.toString(16).padStart(2, '0')).join('')
		);
		const receipt = await signedReceipt(await statementEntryDigest(entry), sealer, INSIDE_MS, {
			1000: certificate
		});
		return { state: 'receipted', receiptB64: b64(receipt) };
	}

	it('verifies under the wallet address through the delegated sealer key', async () => {
		const entry = buildUserEnvelope(claims, walletKey);
		const userLeaf = await walletReceipt(entry, await generateP256());
		const result = await verifyUserLeafReceipt(b64(entry), userLeaf, addressOf(walletKey));
		expect(result.checks.filter((c) => !c.ok)).toEqual([]);
		expect(check(result, 'user-leaf-receipt')?.detail).toMatch(/under the user's wallet/);
	});

	it('is refused under a different wallet address', async () => {
		const entry = buildUserEnvelope(claims, walletKey);
		const userLeaf = await walletReceipt(entry, await generateP256());
		const result = await verifyUserLeafReceipt(
			b64(entry),
			userLeaf,
			addressOf(new Uint8Array(32).fill(9))
		);
		expect(check(result, 'user-leaf-receipt')?.ok).toBe(false);
	});

	it('is refused for a statement other than the one receipted', async () => {
		const entry = buildUserEnvelope(claims, walletKey);
		const userLeaf = await walletReceipt(entry, await generateP256());
		const other = buildUserEnvelope({ ...claims, sessionId: 'session-2' }, walletKey);
		const result = await verifyUserLeafReceipt(b64(other), userLeaf, addressOf(walletKey));
		expect(check(result, 'user-leaf-receipt')?.ok).toBe(false);
	});
});

type UserLeafStub = { state: string; receiptB64: string };
