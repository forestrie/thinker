/**
 * The parent-policy proof (plan-2608-09 W4d): the user-authority parent grant
 * carries the payment bit, and its one receipt verifies under the forest root
 * key. The grant is a real -01 Forestrie-Grant (protocol ADR-0072 D3, D5):
 * fields at -65538, signed payload = their inner hash, receipts at 394.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { encodeCoseSign1Raw, encodeGrantPayload, type Grant } from '@forestrie/encoding';
import { grantFieldsInnerHash } from '@forestrie/receipt-verify';
import { cborEncode } from '../src/forestrie/cbor.ts';
import { verifyParentPolicyOffline } from '../src/forestrie/receipt.ts';
import { INSIDE_MS, exportXy, generateP256 } from './helpers/endorsed.ts';
import { signedReceipt } from './helpers/receipts.ts';

const b64 = (bytes: Uint8Array) => {
	let bin = '';
	for (const b of bytes) bin += String.fromCharCode(b);
	return btoa(bin);
};

// GF_CREATE|GF_EXTEND (0x03) | GF_DERIVED (0x04) | GF_CHILD_PAYMENT_REQUIRED (0x08)
// on wire byte 3, GF_AUTH_LOG (0x01) on byte 7.
const WITH_POLICY = new Uint8Array([0, 0, 0, 0x0f, 0, 0, 0, 0x01]);
const WITHOUT_POLICY = new Uint8Array([0, 0, 0, 0x03, 0, 0, 0, 0x01]);

const grantFor = (flags: Uint8Array): Grant => ({
	logId: new Uint8Array(16).fill(0x11),
	ownerLogId: new Uint8Array(16).fill(0x22),
	grant: flags,
	maxHeight: 0,
	minGrowth: 0,
	grantData: new Uint8Array(64).fill(0x33)
});

/** A completed grant: `receipts` is what rides at 394, or undefined for none. */
async function grantCose(flags: Uint8Array, receipts: unknown[] | undefined): Promise<string> {
	const container = encodeGrantPayload(grantFor(flags));
	const unprotected = new Map<number, unknown>([[-65538, container]]);
	if (receipts) unprotected.set(394, receipts);
	return b64(
		encodeCoseSign1Raw(
			cborEncode(new Map<number, number>([[1, -7]])),
			unprotected,
			await grantFieldsInnerHash(container),
			new Uint8Array(64)
		)
	);
}

let root: CryptoKeyPair;
let rootXy: Uint8Array;
let receipt: Uint8Array;
beforeAll(async () => {
	root = await generateP256();
	rootXy = await exportXy(root.publicKey);
	receipt = await signedReceipt(
		await grantFieldsInnerHash(encodeGrantPayload(grantFor(WITH_POLICY))),
		root,
		INSIDE_MS
	);
});

const check = (r: { checks: { name: string; ok: boolean }[] }, name: string) =>
	r.checks.find((c) => c.name === name);

describe('verifyParentPolicyOffline', () => {
	it('verifies a completed grant under the root key and reads the policy bit', async () => {
		const result = await verifyParentPolicyOffline(await grantCose(WITH_POLICY, [receipt]), rootXy);
		expect(result.checks.filter((c) => !c.ok)).toEqual([]);
		expect(result.ok).toBe(true);
		expect(result.requiresChildPayment).toBe(true);
	});

	it('reads a parent without the policy bit as not requiring payment', async () => {
		const noPolicyReceipt = await signedReceipt(
			await grantFieldsInnerHash(encodeGrantPayload(grantFor(WITHOUT_POLICY))),
			root,
			INSIDE_MS
		);
		const result = await verifyParentPolicyOffline(
			await grantCose(WITHOUT_POLICY, [noPolicyReceipt]),
			rootXy
		);
		expect(result.requiresChildPayment).toBe(false);
	});

	it('fails when the grant carries no receipt at 394', async () => {
		const result = await verifyParentPolicyOffline(await grantCose(WITH_POLICY, undefined), rootXy);
		expect(result.ok).toBe(false);
		expect(check(result, 'parent-receipt')?.ok).toBe(false);
	});

	it('fails under a different root key', async () => {
		const other = await exportXy((await generateP256()).publicKey);
		const result = await verifyParentPolicyOffline(await grantCose(WITH_POLICY, [receipt]), other);
		expect(check(result, 'parent-receipt')?.ok).toBe(false);
	});

	it.each([
		['two receipts', (r: Uint8Array) => [r, r]],
		['a receipt and an element that is not a byte string', (r: Uint8Array) => [r, 7]]
	])('fails when 394 holds %s: a grant carries exactly one', async (_name, at394) => {
		const result = await verifyParentPolicyOffline(
			await grantCose(WITH_POLICY, at394(receipt)),
			rootXy
		);
		expect(result.ok).toBe(false);
		expect(check(result, 'parent-receipt')?.ok).toBe(false);
	});
});
