/**
 * The endorsed per-turn envelope (protocol ADR-0071, ADR-0072 D4, V45,
 * ADR-0077): under passkey custody the browser attaches the passkey's version
 * 3 session-key endorsement, a CWT, to the envelope's PROTECTED header at
 * `kcwt` (label 13) BEFORE signing, so the registered leaf carries everything
 * canopy admission and an offline auditor need. The protected header is inside
 * the Sig_structure, so the session key signs over the endorsement — and a
 * verifier unaware of the label MUST fail to verify the leaf under the root
 * (kid = session x).
 *
 * The entry's unprotected header is ignored by every reader: a `kcwt`,
 * `-65801` or `-65800` there is not an endorsement and refuses nothing. A
 * `-65801` in the protected header is the one thing still refused.
 */
import { readFileSync } from 'node:fs';
import { beforeAll, describe, expect, it } from 'vitest';
import { COSE_LABEL_KCWT } from '@forestrie/encoding';
import {
	extractLeafEndorsement,
	statementEntryDigest,
	verifySessionKeyEndorsement
} from '@forestrie/receipt-verify';
import {
	buildUserEnvelopeEs256,
	EnvelopeEndorsementInvalidError,
	EnvelopeWebauthnEntryUnsupportedError,
	envelopeEndorsement,
	inputCommitment,
	userEnvelopeAlg,
	verifyUserEnvelopeEs256,
	type EnvelopeClaims
} from '../src/forestrie/envelope.ts';
import { cborDecode, cborEncode } from '../src/forestrie/cbor.ts';
import { admitAttestedInputEs256 } from '../src/forestrie/admission.ts';
import { passkeyCustody, type PasskeyCustody } from './helpers/endorsed.ts';

const NONCE = 'ZmFrZS1ub25jZS12YWx1ZQ';
const CLAIMS: EnvelopeClaims = {
	inputHash: inputCommitment(NONCE, 'what is a transparency log?'),
	sessionId: '0a1b2c3d-0000-4000-8000-000000000001',
	issuedAt: '2026-08-29T09:00:00.000Z',
	nonce: NONCE
};
const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');

let custody: PasskeyCustody;
beforeAll(async () => {
	custody = await passkeyCustody();
});

describe('endorsed envelope wire shape', () => {
	it('carries the token at PROTECTED kcwt as the COSE message itself, with an empty unprotected header', async () => {
		const envelope = await buildUserEnvelopeEs256(CLAIMS, custody.sessionSigner, {
			endorsement: custody.endorsement
		});
		const decoded = cborDecode(envelope);
		if (!Array.isArray(decoded)) throw new Error('envelope must be an array');
		expect(decoded[1]).toEqual(new Map());

		const header = cborDecode(decoded[0] as Uint8Array) as Map<number, unknown>;
		expect([...header.keys()].sort((a, b) => a - b)).toEqual([1, 3, 4, COSE_LABEL_KCWT]);
		// kid = the SESSION x; the token is an array, not a byte string wrapping one.
		expect(hex(header.get(4) as Uint8Array)).toBe(hex(custody.sessionSigner.xy.slice(0, 32)));
		const token = header.get(COSE_LABEL_KCWT);
		expect(Array.isArray(token)).toBe(true);
		expect(hex(cborEncode(token as never))).toBe(hex(custody.endorsement));
	});

	it('leaves the protected header at the plain ES256 profile when no endorsement is given (4a custody)', async () => {
		const envelope = await buildUserEnvelopeEs256(CLAIMS, custody.sessionSigner);
		const decoded = cborDecode(envelope) as unknown[];
		expect(decoded[1]).toEqual(new Map());
		const header = cborDecode(decoded[0] as Uint8Array) as Map<number, unknown>;
		expect([...header.keys()].sort((a, b) => a - b)).toEqual([1, 3, 4]);
		expect(envelopeEndorsement(envelope)).toBeNull();
	});

	it('refuses an empty endorsement byte string', async () => {
		await expect(
			buildUserEnvelopeEs256(CLAIMS, custody.sessionSigner, { endorsement: new Uint8Array(0) })
		).rejects.toThrow(/endorsement/);
	});

	it('refuses a token that is not a COSE Sign1 array', async () => {
		await expect(
			buildUserEnvelopeEs256(CLAIMS, custody.sessionSigner, {
				endorsement: cborEncode(new Uint8Array([1, 2, 3]))
			})
		).rejects.toThrow(/COSE Sign1/);
	});
});

describe('the endorsement is readable by both sides', () => {
	it('envelopeEndorsement returns the exact token that was attached', async () => {
		const envelope = await buildUserEnvelopeEs256(CLAIMS, custody.sessionSigner, {
			endorsement: custody.endorsement
		});
		expect(hex(envelopeEndorsement(envelope)!)).toBe(hex(custody.endorsement));
	});

	it('canopy’s reader (receipt-verify extractLeafEndorsement) sees the same token and kid', async () => {
		const envelope = await buildUserEnvelopeEs256(CLAIMS, custody.sessionSigner, {
			endorsement: custody.endorsement
		});
		const extracted = extractLeafEndorsement(envelope);
		if (extracted.kind !== 'ok') throw new Error(`expected ok, got ${extracted.kind}`);
		expect(hex(extracted.endorsement)).toBe(hex(custody.endorsement));
		expect(hex(extracted.kid!)).toBe(hex(custody.sessionSigner.xy.slice(0, 32)));
	});

	it('commits the endorsement in the entry-digest: a different endorsement gives a different leaf', async () => {
		const other = await passkeyCustody({ window: { nbf: 1_790_000_001, exp: 1_790_604_800 } });
		const a = await buildUserEnvelopeEs256(CLAIMS, custody.sessionSigner, {
			endorsement: custody.endorsement
		});
		const b = await buildUserEnvelopeEs256(CLAIMS, custody.sessionSigner, {
			endorsement: other.endorsement
		});
		expect(hex(await statementEntryDigest(a))).not.toBe(hex(await statementEntryDigest(b)));
	});
});

describe('signature scope', () => {
	it('verifies under the SESSION key, the endorsement being part of what it signed', async () => {
		const envelope = await buildUserEnvelopeEs256(CLAIMS, custody.sessionSigner, {
			endorsement: custody.endorsement
		});
		const verified = await verifyUserEnvelopeEs256(envelope, custody.sessionSigner.xy);
		expect(verified.claims).toEqual(CLAIMS);
	});

	it('FAILS to verify under the passkey ROOT — an endorsement-unaware verifier must not pass it', async () => {
		const envelope = await buildUserEnvelopeEs256(CLAIMS, custody.sessionSigner, {
			endorsement: custody.endorsement
		});
		await expect(verifyUserEnvelopeEs256(envelope, custody.rootXy)).rejects.toThrow(
			/kid does not match the trusted root key/
		);
	});
});

/**
 * Hand-assemble an entry so the labels land exactly where a test says: the
 * signature is a placeholder, because these tests only read the envelope.
 */
function entryWith(
	protectedEntries: [number, unknown][],
	unprotectedEntries: [number, unknown][]
): Uint8Array {
	return cborEncode([
		cborEncode(new Map(protectedEntries) as never),
		new Map(unprotectedEntries) as never,
		new TextEncoder().encode('{}'),
		new Uint8Array(64)
	]);
}
const PROTECTED_BASE: [number, unknown][] = [
	[1, -7],
	[3, 'application/json'],
	[4, new Uint8Array(32)]
];

describe('V45: the unprotected header is not read', () => {
	it.each([
		['kcwt', COSE_LABEL_KCWT],
		['-65801', -65801],
		['-65800', -65800],
		['an unknown label', 4242]
	])('does not take an endorsement from, or refuse, an unprotected %s', (_name, label) => {
		const token = cborDecode(custody.endorsement);
		const entry = entryWith(PROTECTED_BASE, [[label, token]]);
		expect(envelopeEndorsement(entry)).toBeNull();
	});

	it('reads the protected kcwt when the unprotected header also carries one', async () => {
		const other = await passkeyCustody();
		const entry = entryWith(
			[...PROTECTED_BASE, [COSE_LABEL_KCWT, cborDecode(custody.endorsement)]],
			[[COSE_LABEL_KCWT, cborDecode(other.endorsement)]]
		);
		expect(hex(envelopeEndorsement(entry)!)).toBe(hex(custody.endorsement));
	});
});

describe('the retired -65801 in the protected header (ADR-0077)', () => {
	it('is refused as endorsement_invalid, never read as an endorsement', () => {
		const entry = entryWith([...PROTECTED_BASE, [-65801, new Uint8Array([1, 2, 3])]], []);
		expect(() => envelopeEndorsement(entry)).toThrow(EnvelopeEndorsementInvalidError);
	});

	it('is refused even beside a valid kcwt', () => {
		const entry = entryWith(
			[
				...PROTECTED_BASE,
				[COSE_LABEL_KCWT, cborDecode(custody.endorsement)],
				[-65801, new Uint8Array([1])]
			],
			[]
		);
		expect(() => envelopeEndorsement(entry)).toThrow(/endorsement_invalid/);
	});
});

describe('an entry whose own alg is -65800 (ADR-0077 D2, leaf-admission 5.5)', () => {
	it('keeps the reason webauthn_entry_unsupported, not an undecodable-CBOR 400', () => {
		const entry = entryWith(
			[
				[1, -65800],
				[3, 'application/json'],
				[4, new Uint8Array(32)]
			],
			[]
		);
		let err: unknown;
		try {
			userEnvelopeAlg(entry);
		} catch (e) {
			err = e;
		}
		expect(err).toBeInstanceOf(EnvelopeWebauthnEntryUnsupportedError);
		expect((err as Error).message).toMatch(/^webauthn_entry_unsupported/);
	});
});

describe('a kcwt that is not a COSE message', () => {
	it('is present-but-unusable, never absent', () => {
		const entry = entryWith([...PROTECTED_BASE, [COSE_LABEL_KCWT, new Uint8Array([1, 2])]], []);
		expect(() => envelopeEndorsement(entry)).toThrow(EnvelopeEndorsementInvalidError);
	});
});

describe('the protocol vectors (ADR-0072 D4, ADR-0077, V45)', () => {
	// Copied verbatim from protocol vectors/fixtures/mmr-profile-01.json (see
	// the provenance in the fixture file): the same entries canopy's admission
	// is pinned against.
	const vectors = JSON.parse(
		readFileSync(new URL('./fixtures/protocol-endorsement-vectors.json', import.meta.url), 'utf8')
	) as {
		keys: Record<
			'endorsement_root' | 'statement_signer',
			{ private_hex: string; public_x_hex: string; public_y_hex: string }
		>;
		statements: {
			name: string;
			statement_hex: string;
			expect: { result: 'accept' | 'reject'; entry_digest_hex?: string; reason?: string };
		}[];
	};
	const keys = vectors.keys;
	const statements = vectors.statements;
	const entry = (name: string) => {
		const v = statements.find((s) => s.name === name);
		if (!v) throw new Error(`no vector ${name}`);
		return { ...v, bytes: Uint8Array.from(Buffer.from(v.statement_hex, 'hex')) };
	};

	it.each(['accept/unprotected-kcwt', 'accept/unprotected-label-65801'])(
		'%s is admitted: no endorsement read from the unprotected header, nothing refused',
		async (name) => {
			const v = entry(name);
			expect(envelopeEndorsement(v.bytes)).toBeNull();
			// Admitted as the plain ES256 entry accept/untagged, same entry-digest.
			expect(hex(await statementEntryDigest(v.bytes))).toBe(v.expect.entry_digest_hex);
			expect(v.expect.entry_digest_hex).toBe(entry('accept/untagged').expect.entry_digest_hex);
		}
	);

	it('accept/unprotected-webauthn-envelope: a -65800 envelope in the unprotected header is not refused', () => {
		expect(envelopeEndorsement(entry('accept/unprotected-webauthn-envelope').bytes)).toBeNull();
	});

	it.each([
		'reject/protected-label-65801',
		'reject/protected-label-65801-long-head',
		'reject/protected-label-65801-array'
	])('%s is refused as endorsement_invalid, however the label is written', (name) => {
		expect(() => envelopeEndorsement(entry(name).bytes)).toThrow(EnvelopeEndorsementInvalidError);
		// The /turn route peeks the alg first: it must keep the refusal's reason.
		expect(() => userEnvelopeAlg(entry(name).bytes)).toThrow(EnvelopeEndorsementInvalidError);
	});
	it('the version 3 token in accept/unprotected-kcwt verifies under endorsement_root and builds into an admitted entry', async () => {
		// A real token from the protocol vectors, not one thinker assembled
		// itself: it pins the builder's round trip against a conformant token.
		const unprotected = (cborDecode(entry('accept/unprotected-kcwt').bytes) as unknown[])[1];
		const token = cborEncode((unprotected as Map<number, unknown>).get(COSE_LABEL_KCWT) as never);
		const unhex = (h: string) => Uint8Array.from(Buffer.from(h, 'hex'));
		const root = {
			x: unhex(keys.endorsement_root.public_x_hex),
			y: unhex(keys.endorsement_root.public_y_hex),
			curve: 'P-256' as const
		};
		const signerKey = keys.statement_signer;
		const signerXy = new Uint8Array([
			...unhex(signerKey.public_x_hex),
			...unhex(signerKey.public_y_hex)
		]);

		const verified = await verifySessionKeyEndorsement(token, root, {
			requireUserVerification: true
		});
		if (!verified.ok) throw new Error(`vector endorsement refused: ${verified.reason}`);
		expect(hex(verified.sessionPublicKeyXY)).toBe(hex(signerXy));

		const privateKey = await crypto.subtle.importKey(
			'jwk',
			{
				kty: 'EC',
				crv: 'P-256',
				d: Buffer.from(unhex(signerKey.private_hex)).toString('base64url'),
				x: Buffer.from(unhex(signerKey.public_x_hex)).toString('base64url'),
				y: Buffer.from(unhex(signerKey.public_y_hex)).toString('base64url')
			},
			{ name: 'ECDSA', namedCurve: 'P-256' },
			false,
			['sign']
		);
		const signer = {
			publicKeyXY: () => Promise.resolve(signerXy),
			sign: async (bytes: Uint8Array) =>
				new Uint8Array(
					await crypto.subtle.sign(
						{ name: 'ECDSA', hash: 'SHA-256' },
						privateKey,
						bytes as BufferSource
					)
				)
		};
		const built = await buildUserEnvelopeEs256(CLAIMS, signer, { endorsement: token });
		expect(hex(envelopeEndorsement(built) as Uint8Array)).toBe(hex(token));
		const admitted = await admitAttestedInputEs256(built, 'what is a transparency log?', {
			rootPublicKeyXY: new Uint8Array([...root.x, ...root.y]),
			requireUserVerification: true,
			clock: 'receipt-rung'
		});
		expect(admitted.signer.kind).toBe('endorsed');
	});
});
