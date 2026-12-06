/**
 * Equivalence proof for the WebCrypto grant signer.
 *
 * This is the riskiest single change in the authority port: if the wire bytes
 * drift from what @forestrie/grant-builder produces, every grant this Worker
 * issues is rejected by the lane — or worse, accepted and unverifiable later.
 *
 * The obvious test — "sign the same payload both ways and compare bytes" —
 * CANNOT work. ECDSA draws a random `k` per signature (this is not the RFC 6979
 * deterministic signing used for the user envelope), so two signings never agree
 * on any implementation. So equivalence is proved in the two parts that
 * actually matter:
 *
 *   1. every byte of framing outside the signature is identical
 *   2. each implementation's signature verifies under the same public key over
 *      the same Sig_structure — including cross-wise, WebCrypto verifying
 *      Node's output and vice versa
 */
import { describe, expect, it } from 'vitest';
import { createPrivateKey, generateKeyPairSync } from 'node:crypto';
import { dataLogCreateExtendFlags, signGrantPayloadWithEs256Pem } from '@forestrie/grant-builder';
import {
	decodeCoseSign1,
	encodeCborDeterministic,
	encodeGrantPayload,
	intKeyedMap,
	uuidToBytes
} from '@forestrie/encoding';
import {
	decodeForestrieGrantCose,
	grantCommitmentHashFromGrant,
	grantFieldsInnerHash
} from '@forestrie/receipt-verify';
import { grantSigStructure, importAuthorityKey, signGrantPayload } from '../src/sign-grant.ts';

/** `-65537`, the retired idtimestamp label (ADR-0072 D5), as CBOR key bytes. */
const CBOR_KEY_IDTIMESTAMP_HEX = '3a00010000';

/** A P-256 keypair as both a PKCS#8 PEM (Node path) and a JWK (Worker path). */
function keyMaterial() {
	const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
	const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
	const jwk = createPrivateKey(pem).export({ format: 'jwk' });
	return { pem, jwk: JSON.stringify(jwk) };
}

const GRANT = {
	logId: uuidToBytes('0d1f2e3c-4b5a-6978-8796-a5b4c3d2e1f0'),
	ownerLogId: uuidToBytes('f72af27c-8a0a-4ff6-ae99-b48862c8954d'),
	grant: dataLogCreateExtendFlags(),
	maxHeight: 16,
	minGrowth: 0,
	grantData: new Uint8Array(64).fill(5)
};

/** The grant's payload form (keys 1 to 6), what -65538 carries. */
const GRANT_PAYLOAD = encodeGrantPayload(GRANT);

/**
 * The signature is the trailing bstr: 64 bytes plus its 2-byte CBOR header
 * (0x58 0x40). Everything before it is deterministic framing.
 */
const SIGNATURE_FIELD_BYTES = 66;

const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');

describe('wire framing matches @forestrie/grant-builder', () => {
	it('agrees on every byte of framing outside the signature', async () => {
		const { pem, jwk } = keyMaterial();
		const { privateKey } = await importAuthorityKey(jwk);

		const fromNode = signGrantPayloadWithEs256Pem(GRANT_PAYLOAD, pem);
		const fromWorker = await signGrantPayload(GRANT_PAYLOAD, privateKey);

		expect(fromWorker.length).toBe(fromNode.length);
		expect(hex(fromWorker.subarray(0, -SIGNATURE_FIELD_BYTES))).toBe(
			hex(fromNode.subarray(0, -SIGNATURE_FIELD_BYTES))
		);
	});

	it('emits the ES256 protected header and the grant fields at -65538, nothing else', async () => {
		const { jwk } = keyMaterial();
		const { privateKey } = await importAuthorityKey(jwk);
		const signed = await signGrantPayload(GRANT_PAYLOAD, privateKey);

		// 0x84 array(4), 0x43 bstr(3), then {1: -7}; 0xa1 opens the unprotected map(1)
		expect(hex(signed.subarray(0, 5))).toBe('8443a10126');
		expect(signed[5]).toBe(0xa1);
		const unprotected = intKeyedMap(decodeCoseSign1(signed)!.unprotected);
		expect([...unprotected.keys()]).toEqual([-65538]);
		expect(hex(unprotected.get(-65538) as Uint8Array)).toBe(hex(GRANT_PAYLOAD));
	});

	it('does not write -65537: the idtimestamp rides in the receipt (ADR-0072 D5)', async () => {
		const { jwk } = keyMaterial();
		const { privateKey } = await importAuthorityKey(jwk);
		const signed = await signGrantPayload(GRANT_PAYLOAD, privateKey);
		expect(hex(signed)).not.toContain(CBOR_KEY_IDTIMESTAMP_HEX);
	});

	it('emits a raw 64-byte r‖s signature, not DER', async () => {
		const { jwk } = keyMaterial();
		const { privateKey } = await importAuthorityKey(jwk);
		const signed = await signGrantPayload(GRANT_PAYLOAD, privateKey);
		// bstr(64) header is 0x58 0x40; a DER signature would be ~70-72 bytes
		// behind a different header.
		expect(hex(signed.subarray(-SIGNATURE_FIELD_BYTES, -64))).toBe('5840');
	});
});

describe("the signed payload is the grant's inner hash (ADR-0072 D3)", () => {
	it("is the grant's entry-digest, so it matches the leaf the sequencer commits", async () => {
		const { jwk } = keyMaterial();
		const { privateKey } = await importAuthorityKey(jwk);
		const signed = await signGrantPayload(GRANT_PAYLOAD, privateKey);

		const payload = decodeCoseSign1(signed)!.payloadBstr;
		const leafEntryDigest = await grantCommitmentHashFromGrant(GRANT);
		expect(hex(payload)).toBe(hex(leafEntryDigest));
	});

	it('is what the verifier recomputes from -65538, so the grant decodes without grant_payload_mismatch', async () => {
		const { jwk } = keyMaterial();
		const { privateKey } = await importAuthorityKey(jwk);
		const signed = await signGrantPayload(GRANT_PAYLOAD, privateKey);

		const decoded = decodeCoseSign1(signed)!;
		const container = intKeyedMap(decoded.unprotected).get(-65538);
		expect(hex(decoded.payloadBstr)).toBe(hex(await grantFieldsInnerHash(container)));
		const { grant, receipts } = await decodeForestrieGrantCose(signed);
		expect(hex(grant.logId)).toBe(hex(GRANT.logId));
		expect(receipts).toEqual([]);
	});

	it('is NOT the SHA-256 of the grant CBOR the -00 authority signed', async () => {
		const { jwk } = keyMaterial();
		const { privateKey } = await importAuthorityKey(jwk);
		const signed = await signGrantPayload(GRANT_PAYLOAD, privateKey);
		const sha256OfCbor = new Uint8Array(await crypto.subtle.digest('SHA-256', GRANT_PAYLOAD));
		expect(hex(decodeCoseSign1(signed)!.payloadBstr)).not.toBe(hex(sha256OfCbor));
	});

	it('refuses a log id whose high 16 bytes are not zero (ADR-0076)', async () => {
		const { jwk } = keyMaterial();
		const { privateKey } = await importAuthorityKey(jwk);
		const highLogId = new Uint8Array(32).fill(1);
		const payload = encodeCborDeterministic(
			new Map<number, unknown>([
				[1, highLogId],
				[2, new Uint8Array(32)],
				[3, GRANT.grant],
				[4, 0],
				[5, 0],
				[6, GRANT.grantData]
			])
		);
		await expect(signGrantPayload(payload, privateKey)).rejects.toThrow(/grant_payload_mismatch/);
	});
});

describe('signatures verify across implementations', () => {
	it('WebCrypto verifies a signature the Node implementation produced', async () => {
		const { pem, jwk } = keyMaterial();
		const { publicKey } = await importAuthorityKey(jwk);

		const fromNode = signGrantPayloadWithEs256Pem(GRANT_PAYLOAD, pem);
		const signature = fromNode.subarray(-64);
		const sigStructure = grantSigStructure(GRANT_PAYLOAD);

		await expect(
			crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, publicKey, signature, sigStructure)
		).resolves.toBe(true);
	});

	it('WebCrypto verifies its own signature', async () => {
		const { jwk } = keyMaterial();
		const { privateKey, publicKey } = await importAuthorityKey(jwk);

		const signed = await signGrantPayload(GRANT_PAYLOAD, privateKey);
		const sigStructure = grantSigStructure(GRANT_PAYLOAD);

		await expect(
			crypto.subtle.verify(
				{ name: 'ECDSA', hash: 'SHA-256' },
				publicKey,
				signed.subarray(-64),
				sigStructure
			)
		).resolves.toBe(true);
	});

	it('rejects a signature over a different payload', async () => {
		const { jwk } = keyMaterial();
		const { privateKey, publicKey } = await importAuthorityKey(jwk);

		const signed = await signGrantPayload(GRANT_PAYLOAD, privateKey);
		const otherStructure = grantSigStructure(encodeGrantPayload({ ...GRANT, maxHeight: 99 }));

		await expect(
			crypto.subtle.verify(
				{ name: 'ECDSA', hash: 'SHA-256' },
				publicKey,
				signed.subarray(-64),
				otherStructure
			)
		).resolves.toBe(false);
	});

	it('rejects a signature made by a different key', async () => {
		const a = await importAuthorityKey(keyMaterial().jwk);
		const b = await importAuthorityKey(keyMaterial().jwk);

		const signed = await signGrantPayload(GRANT_PAYLOAD, a.privateKey);
		const sigStructure = grantSigStructure(GRANT_PAYLOAD);

		await expect(
			crypto.subtle.verify(
				{ name: 'ECDSA', hash: 'SHA-256' },
				b.publicKey,
				signed.subarray(-64),
				sigStructure
			)
		).resolves.toBe(false);
	});
});

describe('importAuthorityKey', () => {
	it('derives the 64-byte x‖y that becomes grantData', async () => {
		const { pem, jwk } = keyMaterial();
		const { publicKeyXY } = await importAuthorityKey(jwk);

		expect(publicKeyXY.length).toBe(64);
		// Same coordinates the Node helper would read off the PEM.
		const nodeJwk = createPrivateKey(pem).export({ format: 'jwk' });
		const b64u = (s: string) => {
			const b64 = s.replace(/-/g, '+').replace(/_/g, '/');
			const bin = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
			return [...bin].map((c) => c.charCodeAt(0).toString(16).padStart(2, '0')).join('');
		};
		expect(hex(publicKeyXY)).toBe(b64u(nodeJwk.x!) + b64u(nodeJwk.y!));
	});

	it('imports the private half as NON-extractable', async () => {
		const { privateKey } = await importAuthorityKey(keyMaterial().jwk);
		expect(privateKey.extractable).toBe(false);
		await expect(crypto.subtle.exportKey('jwk', privateKey)).rejects.toThrow();
	});

	it('imports the public half as extractable — delegation-cose exports it to raw', async () => {
		const { publicKey } = await importAuthorityKey(keyMaterial().jwk);
		expect(publicKey.extractable).toBe(true);
		await expect(crypto.subtle.exportKey('raw', publicKey)).resolves.toBeTruthy();
	});

	it.each([
		['not JSON at all', /not valid JSON/],
		['{"kty":"RSA"}', /must be a P-256 EC key/],
		['{"kty":"EC","crv":"P-384"}', /must be a P-256 EC key/],
		['{"kty":"EC","crv":"P-256","x":"a","y":"b"}', /must carry a private scalar/],
		['{"kty":"EC","crv":"P-256","d":"a"}', /must carry both public coordinates/]
	])('rejects %s', async (jwk, pattern) => {
		await expect(importAuthorityKey(jwk)).rejects.toThrow(pattern);
	});
});
