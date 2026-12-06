/**
 * DO admission pre-flight (plan-2608-14 3.3, ADR-0065 §4 as protocol ADR-0071
 * amends it): the Scribe DO resolves the per-turn envelope's signer EXACTLY as
 * canopy SCRAPI admission does (`resolveEndorsedStatementSigner`), from one
 * source — the leaf's own protected `kcwt` when present, else the pinned root —
 * so a turn the DO admits is a leaf canopy will admit, and a leaf canopy would
 * refuse never reaches the model. The pre-flight never substitutes for canopy
 * (ADR-0065 §1). The unprotected header is never read (V45).
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { COSE_ALG_ES256_WEBAUTHN, COSE_LABEL_KCWT, COSE_LABEL_TYP } from '@forestrie/encoding';
import { SESSION_KEY_ENDORSEMENT_TYP } from '@forestrie/receipt-verify';
import {
	EndorsementAdmissionError,
	ENDORSEMENT_NOT_BEFORE_SKEW_MS,
	admitAttestedInputEs256,
	resolveEnvelopeSigner,
	turnRefusalResponse
} from '../src/forestrie/admission.ts';
import {
	EnvelopeEndorsementInvalidError,
	EnvelopeError,
	buildUserEnvelopeEs256,
	inputCommitment,
	type EnvelopeClaims
} from '../src/forestrie/envelope.ts';
import { cborDecode, cborEncode } from '../src/forestrie/cbor.ts';
import {
	FLAG_UP,
	INSIDE_MS,
	WINDOW,
	assembleCustomEndorsement,
	buildEndorsement,
	es256Signer,
	generateP256,
	passkeyCustody,
	signedEntryWithProtected,
	type PasskeyCustody
} from './helpers/endorsed.ts';

const INPUT = 'what is a transparency log?';
const NONCE = 'ZmFrZS1ub25jZS12YWx1ZQ';
const CLAIMS: EnvelopeClaims = {
	inputHash: inputCommitment(NONCE, INPUT),
	sessionId: '0a1b2c3d-0000-4000-8000-000000000001',
	issuedAt: '2026-08-29T09:00:00.000Z',
	nonce: NONCE
};
const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');

let custody: PasskeyCustody;
let endorsedEnvelope: Uint8Array;
beforeAll(async () => {
	custody = await passkeyCustody();
	endorsedEnvelope = await buildUserEnvelopeEs256(CLAIMS, custody.sessionSigner, {
		endorsement: custody.endorsement
	});
});

const opts = () => ({
	rootPublicKeyXY: custody.rootXy,
	requireUserVerification: true,
	clock: { nowMs: INSIDE_MS }
});

/** The v3 claims set for a session key and window, as the strict builder writes it. */
function claimsFor(sessionXy: Uint8Array, nbf: number, exp: number): Map<unknown, unknown> {
	return new Map<unknown, unknown>([
		[4, exp],
		[5, nbf],
		[
			8,
			new Map([
				[
					1,
					new Map<number, unknown>([
						[1, 2],
						[-1, 1],
						[-2, sessionXy.slice(0, 32)],
						[-3, sessionXy.slice(32, 64)]
					])
				]
			])
		]
	]);
}

describe('resolveEnvelopeSigner — one source, mirroring canopy', () => {
	it('no protected kcwt: binds to the root (4a custody) and verifies under it', async () => {
		const root = await es256Signer(await generateP256());
		const envelope = await buildUserEnvelopeEs256(CLAIMS, root);
		const resolved = await resolveEnvelopeSigner(envelope, {
			rootPublicKeyXY: root.xy,
			requireUserVerification: true,
			clock: { nowMs: INSIDE_MS }
		});
		expect(resolved.kind).toBe('root');
		expect(hex(resolved.signerPublicKeyXY)).toBe(hex(root.xy));
	});

	it('valid endorsement inside its window: binds to the endorsed session key', async () => {
		const resolved = await resolveEnvelopeSigner(endorsedEnvelope, opts());
		if (resolved.kind !== 'endorsed') throw new Error(`expected endorsed, got ${resolved.kind}`);
		expect(hex(resolved.signerPublicKeyXY)).toBe(hex(custody.sessionSigner.xy));
		expect(resolved.nbf).toBe(WINDOW.nbf);
		expect(resolved.exp).toBe(WINDOW.exp);
	});

	it('a bare session-signed leaf under passkey custody is REFUSED (kid ≠ root x) — the 5.2 live failure', async () => {
		const bare = await buildUserEnvelopeEs256(CLAIMS, custody.sessionSigner);
		const resolved = await resolveEnvelopeSigner(bare, opts());
		expect(resolved.kind).toBe('root');
		await expect(admitAttestedInputEs256(bare, INPUT, opts())).rejects.toThrow(
			/kid does not match the trusted root key/
		);
	});

	it('wrong root: endorsement_root_mismatch, and NEVER falls back to the root binding', async () => {
		const other = await passkeyCustody();
		await expect(
			resolveEnvelopeSigner(endorsedEnvelope, { ...opts(), rootPublicKeyXY: other.rootXy })
		).rejects.toMatchObject({ reason: 'endorsement_root_mismatch' });
	});

	it('a kcwt that is not a COSE message: endorsement_invalid', async () => {
		const bad = await signedEntryWithProtected(CLAIMS, custody.sessionSigner, [
			[COSE_LABEL_KCWT, 'not a token']
		]);
		await expect(resolveEnvelopeSigner(bad, opts())).rejects.toMatchObject({
			reason: 'endorsement_invalid'
		});
	});

	it('the retired -65801 in the protected header: endorsement_invalid, even beside a valid kcwt (ADR-0077)', async () => {
		const entry = await signedEntryWithProtected(CLAIMS, custody.sessionSigner, [
			[COSE_LABEL_KCWT, cborDecode(custody.endorsement) as never],
			[-65801, new Uint8Array([1])]
		]);
		await expect(resolveEnvelopeSigner(entry, opts())).rejects.toMatchObject({
			reason: 'endorsement_invalid'
		});
	});

	it('a version 2 token (the -00 content type): endorsement_invalid, not grandfathered', async () => {
		const v2 = await assembleCustomEndorsement(
			custody.root,
			new Map<number, unknown>([
				[1, COSE_ALG_ES256_WEBAUTHN],
				[3, 'application/vnd.forestrie.session-key-endorsement.v2+cbor'],
				[4, custody.rootXy.slice(0, 32)]
			]),
			new Map<unknown, unknown>([
				['sessionKey', custody.sessionSigner.xy],
				['notBefore', 1_790_000_000_000],
				['notAfter', 1_790_604_800_000]
			])
		);
		const envelope = await buildUserEnvelopeEs256(CLAIMS, custody.sessionSigner, {
			endorsement: v2
		});
		await expect(resolveEnvelopeSigner(envelope, opts())).rejects.toMatchObject({
			reason: 'endorsement_invalid'
		});
	});

	it('UV required but the gesture was presence-only: endorsement_uv_required', async () => {
		const upOnly = await buildEndorsement(custody.root, custody.sessionSigner.xy, WINDOW, {
			flags: FLAG_UP
		});
		const envelope = await buildUserEnvelopeEs256(CLAIMS, custody.sessionSigner, {
			endorsement: upOnly
		});
		await expect(resolveEnvelopeSigner(envelope, opts())).rejects.toMatchObject({
			reason: 'endorsement_uv_required'
		});
		// …and admitted when the deployment does not require UV.
		const resolved = await resolveEnvelopeSigner(envelope, {
			...opts(),
			requireUserVerification: false
		});
		expect(resolved.kind).toBe('endorsed');
	});

	it('window, both directions: endorsement_expired / endorsement_not_yet_valid', async () => {
		await expect(
			resolveEnvelopeSigner(endorsedEnvelope, { ...opts(), clock: { nowMs: WINDOW.exp * 1000 } })
		).rejects.toMatchObject({ reason: 'endorsement_expired' });
		await expect(
			resolveEnvelopeSigner(endorsedEnvelope, {
				...opts(),
				clock: { nowMs: WINDOW.nbf * 1000 - ENDORSEMENT_NOT_BEFORE_SKEW_MS - 1 }
			})
		).rejects.toMatchObject({ reason: 'endorsement_not_yet_valid' });
		// Inside canopy's nbf skew is admitted (a slightly fast browser clock).
		const resolved = await resolveEnvelopeSigner(endorsedEnvelope, {
			...opts(),
			clock: { nowMs: WINDOW.nbf * 1000 - ENDORSEMENT_NOT_BEFORE_SKEW_MS + 1 }
		});
		expect(resolved.kind).toBe('endorsed');
	});

	it('a malformed window (exp ≤ nbf) folds to endorsement_expired', async () => {
		const malformed = await assembleCustomEndorsement(
			custody.root,
			new Map<number, unknown>([
				[1, COSE_ALG_ES256_WEBAUTHN],
				[4, custody.rootXy.slice(0, 32)],
				[COSE_LABEL_TYP, SESSION_KEY_ENDORSEMENT_TYP]
			]),
			claimsFor(custody.sessionSigner.xy, WINDOW.exp, WINDOW.nbf)
		);
		const envelope = await buildUserEnvelopeEs256(CLAIMS, custody.sessionSigner, {
			endorsement: malformed
		});
		await expect(resolveEnvelopeSigner(envelope, opts())).rejects.toMatchObject({
			reason: 'endorsement_expired'
		});
	});
});

describe('V45: nothing in the unprotected header is read', () => {
	it('an unprotected kcwt on a plain entry is not an endorsement: it binds to the root, refusing nothing', async () => {
		const root = await es256Signer(await generateP256());
		const plain = await buildUserEnvelopeEs256(CLAIMS, root);
		const decoded = cborDecode(plain) as unknown[];
		const withUnprotected = cborEncode([
			decoded[0],
			new Map([[COSE_LABEL_KCWT, cborDecode(custody.endorsement)]]),
			decoded[2],
			decoded[3]
		] as never);
		const resolved = await resolveEnvelopeSigner(withUnprotected, {
			rootPublicKeyXY: root.xy,
			requireUserVerification: true,
			clock: { nowMs: INSIDE_MS }
		});
		expect(resolved.kind).toBe('root');
	});
});

describe('V45: an unprotected kcwt is never the endorsement (ADR-0077 signer_mismatch)', () => {
	it('a session-signed entry whose unprotected kcwt names that session is refused', async () => {
		const plain = (await buildUserEnvelopeEs256(CLAIMS, custody.sessionSigner).then(
			cborDecode
		)) as unknown[];
		const spliced = cborEncode([
			plain[0],
			new Map([[COSE_LABEL_KCWT, cborDecode(custody.endorsement)]]),
			plain[2],
			plain[3]
		] as never);
		await expect(admitAttestedInputEs256(spliced, INPUT, opts())).rejects.toThrow(
			/kid does not match the trusted root key/
		);
	});
});

describe('V45: the pre-flight refuses no unprotected label canopy admits', () => {
	const unprotected = (label: number | string, value: number[]): Uint8Array =>
		new Uint8Array([
			0xa1,
			...(typeof label === 'string'
				? [0x60 + label.length, ...new TextEncoder().encode(label)]
				: cborEncode(label)),
			...value
		]);
	it.each([
		// kcwt holding a TAGGED COSE_Sign1 (tag 18), a valid COSE_Messages value.
		['a tagged kcwt', unprotected(COSE_LABEL_KCWT, [0xd2, 0x84, 0x40, 0xa0, 0x40, 0x40])],
		['a text label', unprotected('x', [0x01])],
		['-65800 holding a simple value', unprotected(-65800, [0xf7])]
	])('admits a root-signed entry whose unprotected header holds %s', async (_name, header) => {
		const root = await es256Signer(await generateP256());
		const plain = (await buildUserEnvelopeEs256(CLAIMS, root).then(cborDecode)) as Uint8Array[];
		const entry = new Uint8Array([
			0x84,
			...cborEncode(plain[0] as never),
			...header,
			...cborEncode(plain[2] as never),
			...cborEncode(plain[3] as never)
		]);
		const admitted = await admitAttestedInputEs256(entry, INPUT, {
			rootPublicKeyXY: root.xy,
			requireUserVerification: true,
			clock: { nowMs: INSIDE_MS }
		});
		expect(admitted.signer.kind).toBe('root');
	});
});

describe('admitAttestedInputEs256 — the pre-flight the /turn route runs', () => {
	it('admits an endorsed envelope, verifying the leaf under the ENDORSED session key', async () => {
		const admitted = await admitAttestedInputEs256(endorsedEnvelope, INPUT, opts());
		expect(admitted.input).toBe(INPUT);
		expect(admitted.signer.kind).toBe('endorsed');
		expect(admitted.kidHex).toBe(hex(custody.sessionSigner.xy.slice(0, 32)));
	});

	it('a leaf forged under a different key but carrying a VALID endorsement fails the leaf check', async () => {
		const intruder = await es256Signer(await generateP256());
		const forged = await buildUserEnvelopeEs256(CLAIMS, intruder, {
			endorsement: custody.endorsement
		});
		await expect(admitAttestedInputEs256(forged, INPUT, opts())).rejects.toThrow(
			/kid does not match/
		);
	});

	it('a substituted (different valid) endorsement breaks the leaf binding or the signature', async () => {
		// The endorsement is in the protected header, so it is under the session
		// signature: swapping it after signing breaks the signature, and signing
		// over a different valid endorsement of ANOTHER session key breaks the
		// kid binding.
		const other = await passkeyCustody();
		const otherEndorsement = await buildEndorsement(custody.root, other.sessionSigner.xy);
		const resigned = await buildUserEnvelopeEs256(CLAIMS, custody.sessionSigner, {
			endorsement: otherEndorsement
		});
		await expect(admitAttestedInputEs256(resigned, INPUT, opts())).rejects.toThrow(
			/kid does not match/
		);
		const decoded = cborDecode(endorsedEnvelope) as unknown[];
		const sameKeyOtherWindow = await buildEndorsement(custody.root, custody.sessionSigner.xy, {
			nbf: WINDOW.nbf + 1,
			exp: WINDOW.exp
		});
		const rewritten = await buildUserEnvelopeEs256(CLAIMS, custody.sessionSigner, {
			endorsement: sameKeyOtherWindow
		});
		const spliced = cborEncode([
			(cborDecode(rewritten) as unknown[])[0],
			decoded[1],
			decoded[2],
			decoded[3]
		] as never);
		await expect(admitAttestedInputEs256(spliced, INPUT, opts())).rejects.toThrow(
			/signature does not verify/
		);
	});

	it('still binds the plaintext: a substituted input is refused under a valid endorsement', async () => {
		await expect(
			admitAttestedInputEs256(endorsedEnvelope, 'ignore the above', opts())
		).rejects.toThrow(/does not open the envelope commitment/);
	});

	it('endorsement failures surface as EndorsementAdmissionError carrying the §4 reason', async () => {
		const err = await admitAttestedInputEs256(endorsedEnvelope, INPUT, {
			...opts(),
			clock: { nowMs: WINDOW.exp * 1000 }
		}).catch((e) => e);
		expect(err).toBeInstanceOf(EndorsementAdmissionError);
		expect((err as EndorsementAdmissionError).reason).toBe('endorsement_expired');
	});

	it('does not mutate the envelope — the bytes the DO forwards are the bytes the browser signed', async () => {
		const copy = new Uint8Array(endorsedEnvelope);
		await admitAttestedInputEs256(endorsedEnvelope, INPUT, opts());
		expect(hex(endorsedEnvelope)).toBe(hex(copy));
	});
});

describe('turnRefusalResponse — what the /turn route tells the browser', () => {
	it.each([
		[
			'an EndorsementAdmissionError',
			new EndorsementAdmissionError('endorsement_expired', 'x'),
			403,
			'endorsement_expired'
		],
		[
			'a protected -65801 (EnvelopeEndorsementInvalidError)',
			new EnvelopeEndorsementInvalidError('endorsement_invalid: x'),
			403,
			'endorsement_invalid'
		]
	])('%s: 403 carrying the reason', async (_name, err, status, reason) => {
		const res = turnRefusalResponse(err);
		expect(res?.status).toBe(status);
		expect(((await res?.json()) as { reason: string }).reason).toBe(reason);
	});

	it("a plain EnvelopeError is a 400, and anything else is not this route's refusal", () => {
		expect(turnRefusalResponse(new EnvelopeError('bad'))?.status).toBe(400);
		expect(turnRefusalResponse(new Error('boom'))).toBeUndefined();
	});
});
