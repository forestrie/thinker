/**
 * Sealing delegation from workerd (FOR-390 / ADR-0052) — the agent's data
 * log is owned by the agent's own key (its creation grant's `grantData` =
 * the agent kid), so K(L) for that log lives in the DO and only the agent
 * can authorize a sealer to publish its checkpoints. Without this, writes
 * sequence but no checkpoint ever covers them and receipts 404 forever.
 *
 * A Workers port of the `forestrie delegate` CLI flow (public coordinator
 * endpoints only; no operator token):
 *
 *   1. GET  {coordinator}/api/logs/{logId}/pending-delegation — find the
 *      STANDING delegate-key entry (has `suggestedTtlSeconds`, no `mmrStart`).
 *   2. Verify the registrar voucher (COSE Sign1 over claims
 *      {1: sealerId, 2: epoch, 3: publicKey}) against the pinned registrar
 *      key — fail closed.
 *   3. Build the delegation certificate + on-chain proof over mmr 0..end,
 *      signed by K(L) (the DO key handle — never exported).
 *   4. POST {coordinator}/api/delegations/certificate.
 *
 * The PEM handling in the CLI is replaced by the provider's
 * `signingKeyPair()`; everything else is the same published-library code
 * (`@forestrie/delegation-cose`, `@forestrie/encoding`).
 */
import {
	buildDelegationCertificateEs256,
	buildDelegationCertificateKs256,
	buildDelegationCertificateWebauthn,
	buildOnchainDelegationToBeSignedWebauthn,
	decodeDelegatedCoseKeyFromBytes,
	formatDecimalUint64,
	parseDelegatedCoseKeyFromPayload,
	parseDelegationCertificate,
	signOnchainDelegationEs256,
	signOnchainDelegationKs256,
	type DelegationInput,
	type SignWebauthnAssertion
} from '@forestrie/delegation-cose';
import {
	decodeCborDeterministic,
	decodeCoseSign1,
	uuidToBytes,
	verifyCoseSign1WithParsedKey,
	type ParsedEcPublicKey
} from '@forestrie/encoding';
import type { KeyProvider } from '../keys/provider.ts';

// Re-exported so browser callers building a KeyProvider adapter for
// delegateSealing (scribe-ui's UserRootKey) can take the type from this
// subpath without importing the package index, which drags the whole DO
// (and its workers-types ambience) into their typecheck graph.
export type { KeyProvider } from '../keys/provider.ts';
// Ceremony callback types for delegateSealingWebauthn — re-exported for the
// same reason as KeyProvider (browser callers import this subpath only).
export type { SignWebauthnAssertion, WebauthnAssertionResult } from '@forestrie/delegation-cose';

/**
 * Horizon lease default: effectively unbounded (matches the CLI's
 * Number.MAX_SAFE_INTEGER). A uint64 (FOR-613): the certificate carries the
 * range as CBOR major type 0 and delegation-cose ≥0.5 takes it as bigint.
 */
const DEFAULT_HORIZON_MMR_END = BigInt(Number.MAX_SAFE_INTEGER);

const CLAIM_SEALER_ID = 1;
const CLAIM_EPOCH = 2;
const CLAIM_PUBLIC_KEY = 3;

export class DelegateError extends Error {
	// Explicit field (not a TS parameter property): this module is imported by
	// node scripts via type stripping, which rejects parameter properties.
	readonly httpStatus?: number;
	constructor(message: string, httpStatus?: number) {
		super(`delegate: ${message}`);
		this.httpStatus = httpStatus;
	}
}

type StandingEntry = {
	delegatedPublicKey: string;
	suggestedTtlSeconds?: number;
	/** Range-bearing (non-standing) entries only; canonical decimal string. */
	mmrStart?: string;
	voucher?: string;
	sealerId?: string;
	epoch?: number | string;
};

function b64ToBytes(b64: string): Uint8Array {
	const bin = atob(b64);
	const out = new Uint8Array(bin.length);
	for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
	return out;
}

function bytesToB64(bytes: Uint8Array): string {
	let bin = '';
	for (const b of bytes) bin += String.fromCharCode(b);
	return btoa(bin);
}

function bytesToHex(bytes: Uint8Array): string {
	let out = '';
	for (const b of bytes) out += b.toString(16).padStart(2, '0');
	return out;
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
	if (a.length !== b.length) return false;
	let diff = 0;
	for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
	return diff === 0;
}

async function verifyVoucher(standing: StandingEntry, pinnedKeyXY: Uint8Array): Promise<void> {
	if (!standing.voucher || !standing.sealerId || standing.epoch === undefined)
		throw new DelegateError('standing entry is missing its registrar voucher — refusing to bind');
	if (pinnedKeyXY.length !== 64) throw new DelegateError('known sealer key must be 64 bytes x‖y');
	const pinned: ParsedEcPublicKey = {
		x: pinnedKeyXY.slice(0, 32),
		y: pinnedKeyXY.slice(32),
		curve: 'P-256'
	};
	const voucherBytes = b64ToBytes(standing.voucher);
	if (!(await verifyCoseSign1WithParsedKey(voucherBytes, pinned)))
		throw new DelegateError('registrar voucher signature failed — refusing to bind');
	const decoded = decodeCoseSign1(voucherBytes);
	if (decoded === null) throw new DelegateError('registrar voucher undecodable');
	const claims = decodeCborDeterministic(decoded.payloadBstr);
	if (!(claims instanceof Map)) throw new DelegateError('registrar voucher claims undecodable');
	if (claims.get(CLAIM_SEALER_ID) !== standing.sealerId)
		throw new DelegateError('registrar voucher sealerId mismatch');
	if (String(claims.get(CLAIM_EPOCH)) !== String(standing.epoch))
		throw new DelegateError('registrar voucher epoch mismatch');
	const vouchedKey = claims.get(CLAIM_PUBLIC_KEY);
	if (
		!(vouchedKey instanceof Uint8Array) ||
		!constantTimeEqual(vouchedKey, b64ToBytes(standing.delegatedPublicKey))
	)
		throw new DelegateError('registrar voucher publicKey mismatch');
}

export interface DelegateSealingParams {
	coordinatorUrl: string;
	/** The log to delegate — the agent's own data log (K(L) = agent key). */
	logId: string;
	/** Pinned registrar voucher key, base64 x‖y (64 bytes). */
	knownSealerKeyB64: string;
	/** Exclusive MMR end of the horizon lease (uint64; mmrStart is fixed 0). */
	horizonMmrEnd?: bigint;
	ttlSeconds?: number;
}

export interface DelegateSealingResult {
	sealerId: string;
	epoch: number | string;
	/**
	 * Exclusive MMR end of the lease, as the canonical decimal string the
	 * coordinator's JSON contract uses: callers spread this
	 * result into JSON responses, and a JSON number loses precision above 2^53.
	 */
	mmrEnd: string;
	expiresAt: number;
}

/**
 * Resolve the standing delegate-key entry for a log and verify its registrar
 * voucher — the shared front half of the ES256 (DO/agent) and KS256 (user
 * wallet, client-side) delegation paths.
 */
async function resolveStanding(
	params: DelegateSealingParams,
	fetchImpl: typeof fetch
): Promise<StandingEntry> {
	const pendingRes = await fetchImpl(
		`${params.coordinatorUrl}/api/logs/${params.logId}/pending-delegation`
	);
	if (!pendingRes.ok)
		throw new DelegateError(
			`pending-delegation fetch failed: ${(await pendingRes.text()).slice(0, 200)}`,
			pendingRes.status
		);
	const pending = (await pendingRes.json()) as { entries?: StandingEntry[] };
	const standing = (pending.entries ?? []).find(
		(e) => e.suggestedTtlSeconds !== undefined && e.mmrStart === undefined
	);
	if (!standing) throw await explainMissingStanding(params, fetchImpl);
	await verifyVoucher(standing, b64ToBytes(params.knownSealerKeyB64));
	return standing;
}

/**
 * Why the coordinator offered no standing entry. The C3 entry is gated on two
 * facts about the LOG, not the caller (canopy `standingDelegationEntry`): a
 * public root registered for it (C1) and a live sealer delegate key on the
 * lane. The sealer key is registered once per lane by the custodian and
 * outlives any one log, so in practice the missing half is the public root —
 * a log the coordinator has never heard of (created against a forest that has
 * since been re-provisioned, or whose root forward never landed). One extra
 * public GET tells the two apart; on any probe failure the combined message
 * stands.
 */
async function explainMissingStanding(
	params: DelegateSealingParams,
	fetchImpl: typeof fetch
): Promise<DelegateError> {
	let rootStatus: number | undefined;
	try {
		const rootRes = await fetchImpl(
			`${params.coordinatorUrl}/api/logs/${params.logId}/public-root`
		);
		rootStatus = rootRes.status;
	} catch {
		rootStatus = undefined;
	}
	if (rootStatus === 404)
		return new DelegateError(
			`log ${params.logId} is not registered with the coordinator (no public root) — it cannot be delegated; if the forest was re-provisioned this log belongs to the old one and needs a fresh log`,
			404
		);
	if (rootStatus !== undefined && rootStatus >= 200 && rootStatus < 300)
		return new DelegateError(
			`log ${params.logId} has a public root but the coordinator has no live sealer delegate key for the lane — the custodian has not registered one yet (or it expired); retry once the sealer is up`
		);
	return new DelegateError(
		'no standing delegate-key entry for log — register a public root and a sealer delegate key first'
	);
}

async function submitCertificate(
	params: DelegateSealingParams,
	standing: StandingEntry,
	certificate: Uint8Array,
	onchainSignature: Uint8Array,
	mmrStart: bigint,
	mmrEnd: bigint,
	fetchImpl: typeof fetch,
	/**
	 * WebAuthn root only (4.2): the on-chain proof's assertion parts. The
	 * coordinator verifies them via the ADR-0008 contract mirror and
	 * re-assembles the proof's `algData` from the stored fields at issue.
	 */
	onchainAssertion?: { authenticatorData: Uint8Array; clientDataJSON: Uint8Array }
): Promise<DelegateSealingResult> {
	const info = parseDelegationCertificate(certificate);
	// The coordinator's JSON contract carries range bounds as canonical
	// decimal strings; a JSON number gets 400.
	const submitRes = await fetchImpl(`${params.coordinatorUrl}/api/delegations/certificate`, {
		method: 'POST',
		headers: { 'Content-Type': 'application/json' },
		body: JSON.stringify({
			logId: params.logId,
			mmrStart: formatDecimalUint64(mmrStart),
			mmrEnd: formatDecimalUint64(mmrEnd),
			delegatedPublicKey: standing.delegatedPublicKey,
			certificate: bytesToB64(certificate),
			issuedAt: info.issuedAt,
			expiresAt: info.expiresAt,
			onchainSignature: bytesToB64(onchainSignature),
			...(onchainAssertion
				? {
						onchainAuthenticatorData: bytesToB64(onchainAssertion.authenticatorData),
						onchainClientDataJSON: bytesToB64(onchainAssertion.clientDataJSON)
					}
				: {})
		})
	});
	if (!submitRes.ok)
		throw new DelegateError(
			`certificate submit failed: ${(await submitRes.text()).slice(0, 200)}`,
			submitRes.status
		);
	return {
		sealerId: standing.sealerId!,
		epoch: standing.epoch!,
		mmrEnd: formatDecimalUint64(mmrEnd),
		expiresAt: info.expiresAt
	};
}

/** Authorize the lane's vouched sealer for `logId`, signing with K(L). */
export async function delegateSealing(
	keys: KeyProvider,
	params: DelegateSealingParams,
	fetchImpl: typeof fetch = fetch
): Promise<DelegateSealingResult> {
	if (!keys.signingKeyPair)
		throw new DelegateError('key provider cannot expose a signing key pair');
	const keyPair = await keys.signingKeyPair();

	const standing = await resolveStanding(params, fetchImpl);
	const mmrStart = 0n;
	const mmrEnd = params.horizonMmrEnd ?? DEFAULT_HORIZON_MMR_END;
	const logIdHex32 = bytesToHex(uuidToBytes(params.logId));
	const delegatedPublicKeyBytes = b64ToBytes(standing.delegatedPublicKey);

	const certInput: DelegationInput = {
		logIdHex32,
		mmrStart,
		mmrEnd,
		delegatedPublicKeyCbor: delegatedPublicKeyBytes
	};
	const ttlSeconds = params.ttlSeconds ?? standing.suggestedTtlSeconds;
	if (ttlSeconds !== undefined) certInput.ttlSeconds = ttlSeconds;
	const certificate = await buildDelegationCertificateEs256(certInput, keyPair);
	const delegated = parseDelegatedCoseKeyFromPayload(
		decodeDelegatedCoseKeyFromBytes(delegatedPublicKeyBytes)
	);
	const onchainProof = await signOnchainDelegationEs256(
		{
			logIdHex: logIdHex32,
			mmrStart,
			mmrEnd,
			delegatedKeyX: delegated.x,
			delegatedKeyY: delegated.y
		},
		keyPair
	);
	return submitCertificate(
		params,
		standing,
		certificate,
		onchainProof.signature,
		mmrStart,
		mmrEnd,
		fetchImpl
	);
}

/**
 * KS256 variant (M5, O4 separate leaf): the USER's log is owned by their
 * wallet key (grant_user's grantData = the 20-byte address), so only the
 * wallet can authorize the lane's sealer for it. This runs CLIENT-side —
 * the demo client holds the wallet key; the DO never sees it. Same standing
 * entry + voucher gate as the ES256 path; only the signatures differ.
 * Without this lease the user's leaves sequence but never seal (receipts
 * stay pending) — the agent's leaves are unaffected.
 */
export async function delegateSealingKs256(
	walletPrivateKeyHex: string,
	rootSignerAddress: Uint8Array,
	params: DelegateSealingParams,
	fetchImpl: typeof fetch = fetch
): Promise<DelegateSealingResult> {
	if (rootSignerAddress.length !== 20)
		throw new DelegateError('root signer address must be 20 bytes');
	const standing = await resolveStanding(params, fetchImpl);
	const mmrStart = 0n;
	const mmrEnd = params.horizonMmrEnd ?? DEFAULT_HORIZON_MMR_END;
	const logIdHex32 = bytesToHex(uuidToBytes(params.logId));
	const delegatedPublicKeyBytes = b64ToBytes(standing.delegatedPublicKey);

	const certInput: DelegationInput = {
		logIdHex32,
		mmrStart,
		mmrEnd,
		delegatedPublicKeyCbor: delegatedPublicKeyBytes
	};
	const ttlSeconds = params.ttlSeconds ?? standing.suggestedTtlSeconds;
	if (ttlSeconds !== undefined) certInput.ttlSeconds = ttlSeconds;
	const certificate = await buildDelegationCertificateKs256(
		certInput,
		rootSignerAddress,
		walletPrivateKeyHex
	);
	const delegated = parseDelegatedCoseKeyFromPayload(
		decodeDelegatedCoseKeyFromBytes(delegatedPublicKeyBytes)
	);
	const onchainProof = signOnchainDelegationKs256(
		{
			logIdHex: logIdHex32,
			mmrStart,
			mmrEnd,
			delegatedKeyX: delegated.x,
			delegatedKeyY: delegated.y
		},
		walletPrivateKeyHex
	);
	return submitCertificate(
		params,
		standing,
		certificate,
		onchainProof.signature,
		mmrStart,
		mmrEnd,
		fetchImpl
	);
}

/**
 * WebAuthn variant (plan-2608-13 Phase 4.2, ADR-0063): the USER's log is
 * owned by their passkey (grant_user's grantData = the passkey's 64-byte
 * x‖y), and a passkey signs only WebAuthn assertions — one per artifact,
 * two gestures per ceremony (Q1): the delegation certificate carries its
 * own assertion envelope (unprotected label -65800), and the on-chain
 * proof's assertion rides the submit's assertion fields so the coordinator
 * can verify it (ADR-0008 contract mirror) and re-assemble `algData` at
 * issue. Client-side only — the ceremony needs the authenticator.
 *
 * `getAssertion` is invoked twice, once per 32-byte challenge
 * (`sha256(Sig_structure)` of each artifact); it drives
 * `navigator.credentials.get` and returns the raw assertion parts with the
 * signature converted to low-s P1363 (see `webauthnSignatureToP1363LowS`).
 */
export async function delegateSealingWebauthn(
	rootPublicKeyXY: Uint8Array,
	getAssertion: SignWebauthnAssertion,
	params: DelegateSealingParams,
	fetchImpl: typeof fetch = fetch
): Promise<DelegateSealingResult> {
	if (rootPublicKeyXY.length !== 64)
		throw new DelegateError('passkey root public key must be 64 bytes x‖y');
	const standing = await resolveStanding(params, fetchImpl);
	const mmrStart = 0n;
	const mmrEnd = params.horizonMmrEnd ?? DEFAULT_HORIZON_MMR_END;
	const logIdHex32 = bytesToHex(uuidToBytes(params.logId));
	const delegatedPublicKeyBytes = b64ToBytes(standing.delegatedPublicKey);

	const certInput: DelegationInput = {
		logIdHex32,
		mmrStart,
		mmrEnd,
		delegatedPublicKeyCbor: delegatedPublicKeyBytes
	};
	const ttlSeconds = params.ttlSeconds ?? standing.suggestedTtlSeconds;
	if (ttlSeconds !== undefined) certInput.ttlSeconds = ttlSeconds;

	// Certificate kid: 16-byte truncated SHA-256 of the raw uncompressed
	// point — the same derivation as deriveEs256KidFromPublicKey, from
	// coordinates (a passkey never yields a CryptoKey handle to derive from).
	const point = new Uint8Array(65);
	point[0] = 0x04;
	point.set(rootPublicKeyXY, 1);
	const rootKid = new Uint8Array(
		await crypto.subtle.digest('SHA-256', point as BufferSource)
	).slice(0, 16);

	// Gesture 1: the certificate's own assertion (challenge binds its
	// Sig_structure; the builder runs the ceremony and assembles the envelope).
	const certificate = await buildDelegationCertificateWebauthn(certInput, rootKid, getAssertion);

	// Gesture 2: the on-chain proof's assertion.
	const delegated = parseDelegatedCoseKeyFromPayload(
		decodeDelegatedCoseKeyFromBytes(delegatedPublicKeyBytes)
	);
	const onchainTbs = buildOnchainDelegationToBeSignedWebauthn({
		logIdHex: logIdHex32,
		mmrStart,
		mmrEnd,
		delegatedKeyX: delegated.x,
		delegatedKeyY: delegated.y
	});
	const challenge = new Uint8Array(
		await crypto.subtle.digest('SHA-256', onchainTbs.sigStructureBytes as BufferSource)
	);
	const assertion = await getAssertion(challenge);

	return submitCertificate(
		params,
		standing,
		certificate,
		assertion.signature,
		mmrStart,
		mmrEnd,
		fetchImpl,
		{ authenticatorData: assertion.authenticatorData, clientDataJSON: assertion.clientDataJSON }
	);
}
