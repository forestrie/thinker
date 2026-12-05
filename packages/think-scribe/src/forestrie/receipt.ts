/**
 * Offline receipt verification for a Scribe work unit (plan T8, §2) — the
 * Auditor stand-in primitive behind `scripts/verify-receipts.sh`, and the
 * seam the proof panel (MU) and the Auditor agent (direction B) reuse.
 *
 * Deliberately a subpath export (`@forestrie/think-scribe/forestrie/receipt`),
 * NOT re-exported from the package index: it pulls @forestrie/receipt-verify
 * (and transitively chain-rpc), which the Scribe worker bundle never needs —
 * the DO only collects receipt bytes, it does not verify them.
 *
 * -01 (protocol ADR-0072): a receipt is checked against the entry-digest of
 * the entry itself, computed by `@forestrie/receipt-verify` under the strict
 * envelope (D2). Nothing here hashes the entry or reads an idtimestamp of its
 * own: the idtimestamp rides in the receipt's ts-leaf-data (D1), so an export
 * no longer needs to carry an entry id for a receipt to verify.
 *
 * Trust model (cut 1): "known log key" (FOR-297). The agent's data log is
 * owned by the agent key itself (provision.sh `grant`), so the receipt's
 * delegation certificate is verified under the agent's ES256 public key and
 * the sealer key extracted from it — fully offline, log absent. The binding
 * "this key owns that log" is asserted by key provenance (obtain publicKeyXY
 * out of band, e.g. from GET /identity at enrolment time — not from the same
 * export you are auditing); the genesis-trust-root walk is a later rung.
 */
import {
	decodeForestrieGrantCose,
	importEs256PublicKeyFromGrantDataXy64,
	knownLogKeyFromBytes,
	readStatementEnvelope,
	readUnprotectedHeader,
	verifyEndorsedLeaf,
	verifyGrantReceiptOfflineWithKeys,
	verifyReceiptOfflineWithKeys
} from '@forestrie/receipt-verify';
import { bytesToUuid } from '@forestrie/encoding';
import { EndorsementAdmissionError, resolveEnvelopeSigner } from './admission.ts';
import { cborDecode, cborEncode, type CborMap } from './cbor.ts';
import { outputCommitment, sha256Hex } from '../attestation.ts';
import {
	COSE_ALG_ES256,
	envelopeEndorsement,
	inputCommitment,
	userEnvelopeAlg,
	verifyUserEnvelope,
	verifyUserEnvelopeEs256
} from './envelope.ts';

const ALG = 1;
const KID = 4;
const ES256 = -7;

export class ReceiptError extends Error {}

/** A COSE Sign1 signed statement, opened for inspection and verification. */
export interface ParsedStatement {
	protectedHeader: CborMap;
	/** Signer kid from the protected header (agent: x-coordinate first-32). */
	kid: Uint8Array;
	payload: Uint8Array;
	/** The work-statement JSON claims, if the payload parses as JSON. */
	payloadJson: Record<string, unknown> | null;
	signature: Uint8Array;
	/** Sig_structure bytes — what the signature is actually over. */
	sigStructure: Uint8Array;
}

export function parseSignedStatement(statement: Uint8Array): ParsedStatement {
	let decoded;
	try {
		decoded = cborDecode(statement);
	} catch (err) {
		throw new ReceiptError(`statement is not decodable CBOR: ${err}`);
	}
	if (!Array.isArray(decoded) || decoded.length !== 4)
		throw new ReceiptError('statement is not a COSE Sign1 4-array');
	const [protectedBytes, , payload, signature] = decoded;
	if (
		!(protectedBytes instanceof Uint8Array) ||
		!(payload instanceof Uint8Array) ||
		!(signature instanceof Uint8Array)
	)
		throw new ReceiptError('statement protected/payload/signature must be byte strings');

	const header = cborDecode(protectedBytes);
	if (!(header instanceof Map) || header.get(ALG) !== ES256)
		throw new ReceiptError('statement alg must be ES256 (-7)');
	const kid = header.get(KID);
	if (!(kid instanceof Uint8Array)) throw new ReceiptError('statement kid must be a byte string');

	let payloadJson: Record<string, unknown> | null = null;
	try {
		const parsed: unknown = JSON.parse(new TextDecoder().decode(payload));
		if (parsed && typeof parsed === 'object' && !Array.isArray(parsed))
			payloadJson = parsed as Record<string, unknown>;
	} catch {
		// Non-JSON payloads are legal COSE; binding checks will just fail.
	}

	const sigStructure = cborEncode(['Signature1', protectedBytes, new Uint8Array(0), payload]);
	return { protectedHeader: header, kid, payload, payloadJson, signature, sigStructure };
}

/** Verify the agent's ES256 signature on a parsed statement (T5). */
export async function verifyStatementSignature(
	parsed: ParsedStatement,
	publicKeyXY: Uint8Array
): Promise<boolean> {
	if (publicKeyXY.length !== 64) throw new ReceiptError('agent public key must be 64 bytes x‖y');
	const point = new Uint8Array(65);
	point[0] = 0x04;
	point.set(publicKeyXY, 1);
	const key = await crypto.subtle.importKey(
		'raw',
		point as BufferSource,
		{ name: 'ECDSA', namedCurve: 'P-256' },
		false,
		['verify']
	);
	return crypto.subtle.verify(
		{ name: 'ECDSA', hash: 'SHA-256' },
		key,
		parsed.signature as BufferSource,
		parsed.sigStructure as BufferSource
	);
}

/**
 * One work unit as the Scribe exports it (`GET /receipts`). Everything the
 * auditor needs travels together; `currentOutputText` is what the DO
 * *currently* claims the assistant said for this turn's leaf — recomputed
 * live from its session store at export time, which is exactly the field
 * the tamper beat drives apart from the receipted commitment.
 */
export interface WorkExport {
	workId: string;
	state: string;
	/**
	 * The user's signed envelope. Optional since D2: the statement no longer
	 * embeds it, so an export that omits it simply skips the envelope-side
	 * checks rather than failing — mirroring the transcript-binding skip.
	 */
	envelopeB64?: string;
	/**
	 * The user's own plaintext, present only in a proof bundle the BROWSER
	 * assembles from its local copy (D4). Never exported by the DO and never
	 * seen by the lane; when present it is checked against the envelope's
	 * `H(nonce ‖ input)` commitment, which is what makes the bundle a proof of
	 * *what was said* rather than only that something was.
	 */
	input?: string;
	statementB64?: string;
	entryId?: string;
	receiptB64?: string;
	leafId?: string;
	currentOutputText?: string | null;
	/** O4 separate mode: the envelope's own leaf on the user's log (M5). */
	userLeaf?: UserLeafExport | null;
}

export interface UserLeafExport {
	state: string;
	entryId?: string;
	receiptB64?: string;
	error?: string;
}

export interface WorkCheck {
	name: string;
	ok: boolean;
	detail?: string;
}

export interface WorkVerifyResult {
	ok: boolean;
	checks: WorkCheck[];
}

function decodeBase64(value: string): Uint8Array {
	const bin = atob(value);
	const out = new Uint8Array(bin.length);
	for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
	return out;
}

/**
 * Verify one receipted work unit fully offline. Checks, in dependency order:
 *
 *  1. statement-signature — the agent's ES256 COSE Sign1 verifies under the
 *     caller-trusted key, and the statement kid matches it.
 *  2. receipt — inclusion proof + sealed checkpoint + delegation certificate
 *     verify under the same key as log owner (known-log-key rung).
 *  3. work-binding — workId = SHA-256(user envelope) and the committed
 *     statement names that workId (§7). Since D2 that pair IS the binding;
 *     an export without the envelope falls back to the second conjunct.
 *  4. input-binding — bundle only (D4): the holder's plaintext opens the
 *     envelope's H(nonce ‖ input) commitment.
 *  5. transcript-binding — H(salt ‖ the DO's currently-claimed output text)
 *     equals the committed outputHash. This is the check the tamper beat
 *     breaks: rewrite the DO's memory and the receipts no longer match.
 */
export async function verifyWorkReceipt(
	work: WorkExport,
	agentPublicKeyXY: Uint8Array,
	/**
	 * Trust root for the user leaf (O4): the 20-byte wallet address (KS256
	 * shape) or, since Phase 4a, the 64-byte P-256 x‖y of the user's log
	 * root (ES256 shape) — under passkey custody the PASSKEY. Length selects
	 * the verification rung. Under passkey custody the envelope signer (the
	 * endorsed session key) is resolved from the envelope's OWN protected
	 * kcwt endorsement (protocol ADR-0071), never from the export.
	 */
	userTrustRoot?: Uint8Array | null
): Promise<WorkVerifyResult> {
	const checks: WorkCheck[] = [];
	const fail = (name: string, detail: string): WorkVerifyResult => {
		checks.push({ name, ok: false, detail });
		return { ok: false, checks };
	};

	if (!work.statementB64 || !work.receiptB64)
		return fail(
			'artifacts',
			`work ${work.workId.slice(0, 12)}… is not receipted (state=${work.state})`
		);

	let parsed: ParsedStatement;
	const statement = decodeBase64(work.statementB64);
	try {
		parsed = parseSignedStatement(statement);
	} catch (err) {
		return fail('statement-signature', String(err));
	}
	const kidHex = [...parsed.kid].map((b) => b.toString(16).padStart(2, '0')).join('');
	const keyXHex = [...agentPublicKeyXY.slice(0, parsed.kid.length)]
		.map((b) => b.toString(16).padStart(2, '0'))
		.join('');
	const sigOk = kidHex === keyXHex && (await verifyStatementSignature(parsed, agentPublicKeyXY));
	checks.push({
		name: 'statement-signature',
		ok: sigOk,
		detail: sigOk ? `kid ${kidHex.slice(0, 16)}…` : 'agent signature/kid mismatch'
	});

	let receiptOk = false;
	let receiptDetail: string;
	try {
		const result = await verifyReceiptOfflineWithKeys({
			receiptCbor: decodeBase64(work.receiptB64),
			statement,
			trustKeys: [await importEs256PublicKeyFromGrantDataXy64(agentPublicKeyXY)]
		});
		receiptOk = result.ok;
		receiptDetail = result.ok
			? `entry at mmr index ${result.inclusion?.mmrIndex}`
			: `${result.stage}: ${result.reason ?? 'failed'}`;
	} catch (err) {
		receiptDetail = String(err);
	}
	checks.push({ name: 'receipt', ok: receiptOk, detail: receiptDetail });

	// Work binding. Since D2 the statement no longer repeats the envelope
	// bytes, and it never needed to: `workId ≡ SHA-256(envelope)`, so
	// "the envelope hashes to this workId" AND "the statement names this
	// workId" already prove the statement names exactly those bytes. The old
	// third conjunct (`claims.userEnvelope === work.envelopeB64`) was redundant
	// string equality — and the second route by which plaintext reached the log.
	const claims = parsed.payloadJson ?? {};
	if (work.envelopeB64 !== undefined) {
		const envelope = decodeBase64(work.envelopeB64);
		const workIdOk = (await sha256Hex(envelope)) === work.workId && claims.workId === work.workId;
		checks.push({
			name: 'work-binding',
			ok: workIdOk,
			detail: workIdOk
				? `workId ${work.workId.slice(0, 16)}…`
				: 'workId/envelope do not match the committed statement'
		});
	} else {
		const namesWork = claims.workId === work.workId;
		checks.push({
			name: 'work-binding',
			ok: namesWork,
			detail: namesWork
				? `statement names workId ${work.workId.slice(0, 16)}… (envelope absent from the export)`
				: 'the statement does not name this workId'
		});
	}

	// Input binding (D1/D4): the user's own copy of their prompt opens the
	// commitment their wallet signed. Only a bundle carries this — it is the
	// user's to disclose, which is the entire point of committing the hash.
	if (typeof work.input === 'string' && work.envelopeB64 !== undefined) {
		try {
			const envelope = decodeBase64(work.envelopeB64);
			let claims: { nonce: string; inputHash: string };
			let signerDetail: string;
			if (userEnvelopeAlg(envelope) === COSE_ALG_ES256) {
				// ES256 shape (Phase 4a): no signer recovery — verify under the
				// caller-trusted root. Under passkey custody the envelope carries
				// its endorsement (ADR-0065): the signer chain root → endorsement
				// → session key is resolved from the bytes, and a broken
				// endorsement fails here rather than falling back to the root.
				// The window is the receipt rung's job (against the receipted
				// idtimestamp), not a wall-clock check.
				if (!userTrustRoot || userTrustRoot.length !== 64)
					throw new ReceiptError('ES256 envelope needs the 64-byte user root as trust anchor');
				const signer = await resolveEnvelopeSigner(envelope, {
					rootPublicKeyXY: userTrustRoot,
					requireUserVerification: false,
					clock: 'receipt-rung'
				});
				const verified = await verifyUserEnvelopeEs256(envelope, signer.signerPublicKeyXY);
				claims = verified.claims;
				signerDetail =
					signer.kind === 'endorsed'
						? `endorsed session key x ${verified.kidHex.slice(0, 16)}… (passkey root endorsement inside the leaf)`
						: `signer x ${verified.kidHex.slice(0, 16)}…`;
			} else {
				const verified = await verifyUserEnvelope(envelope);
				claims = verified.claims;
				signerDetail = verified.address;
			}
			const opens = inputCommitment(claims.nonce, work.input) === claims.inputHash;
			checks.push({
				name: 'input-binding',
				ok: opens,
				detail: opens
					? `H(nonce ‖ input) = ${claims.inputHash.slice(0, 16)}… — signed by ${signerDetail}`
					: 'the supplied text does NOT open the commitment the user key signed'
			});
		} catch (err) {
			checks.push({
				name: 'input-binding',
				ok: false,
				detail:
					err instanceof EndorsementAdmissionError
						? `session-key endorsement inside the leaf refused: ${err.reason}`
						: String(err)
			});
		}
	}

	if (work.userLeaf) {
		if (work.envelopeB64 === undefined) {
			// The user leaf IS the envelope, so without those bytes there is no
			// leaf hash to prove inclusion of. Skipped, and said so — a silently
			// missing check reads as a passing one.
			checks.push({
				name: 'user-leaf',
				ok: true,
				detail: 'skipped — the export omits the envelope the leaf is made of'
			});
		} else {
			const userChecks = await verifyUserLeafReceipt(
				work.envelopeB64,
				work.userLeaf,
				userTrustRoot ?? null
			);
			checks.push(...userChecks.checks);
		}
	}

	if (typeof work.currentOutputText === 'string') {
		// Salted since D2: the statement's own salt is the opening, so the check
		// is unchanged in strength but the committed hash no longer leaks short
		// replies to a dictionary attack.
		const currentHash = outputCommitment(
			typeof claims.salt === 'string' ? claims.salt : '',
			work.currentOutputText
		);
		const outputOk = currentHash === claims.outputHash;
		checks.push({
			name: 'transcript-binding',
			ok: outputOk,
			detail: outputOk
				? `outputHash ${currentHash.slice(0, 16)}…`
				: `DO claims ${currentHash.slice(0, 16)}… but the receipted statement commits ${String(claims.outputHash).slice(0, 16)}… — the record has been tampered`
		});
	} else {
		checks.push({
			name: 'transcript-binding',
			ok: true,
			detail: 'skipped — no current transcript claim in the export'
		});
	}

	return { ok: checks.every((c) => c.ok), checks };
}

/**
 * Payment-policy flag predicates on the 8-byte grant flag field, mirroring
 * `@forestrie/grant-builder` `requiresChildPayment` (adr-0062): GF_DERIVED is
 * canopy wire byte 3 mask 0x04 (univocity bit 34), GF_CHILD_PAYMENT_REQUIRED
 * byte 3 mask 0x08 (bit 35). The policy holds only when BOTH are set.
 */
function requiresChildPaymentFlags(grantFlags: Uint8Array): boolean {
	const b3 = grantFlags[3] ?? 0;
	return (b3 & 0x04) !== 0 && (b3 & 0x08) !== 0;
}

export interface ParentPolicyResult {
	ok: boolean;
	/** The decoded parent's payment policy bit (the demo's honesty beat). */
	requiresChildPayment: boolean;
	/** The parent (authority) log the grant creates, canonical uuid. */
	authorityLogId: string;
	checks: WorkCheck[];
}

/** Decode base64 (standard or url-safe, as grant b64 travels) to bytes. */
function decodeGrantBase64(value: string): Uint8Array {
	return decodeBase64(value.replace(/-/g, '+').replace(/_/g, '/'));
}

/**
 * Offline proof that a user grant's PARENT carries the payment policy
 * (plan-2608-09 W4d, ARC-0029 §2): decode the completed user-authority
 * creation grant, read `requiresChildPayment` off its flag bytes, and verify
 * its inclusion receipt under the forest ROOT key (the parent registered
 * into the root log, so the root K(L) anchors its delegation certificate —
 * the same "known log key" rung as the agent leaf). Together: "payment is
 * required for user grants" is a receipt-provable fact of the log, not an
 * operator claim.
 */
export async function verifyParentPolicyOffline(
	parentGrantB64: string,
	rootPublicKeyXY: Uint8Array
): Promise<ParentPolicyResult> {
	const checks: WorkCheck[] = [];
	const done = (requiresChildPayment: boolean, authorityLogId = ''): ParentPolicyResult => ({
		ok: checks.every((c) => c.ok),
		requiresChildPayment,
		authorityLogId,
		checks
	});

	let grant: Awaited<ReturnType<typeof decodeForestrieGrantCose>>['grant'];
	let receipts: Uint8Array[];
	try {
		// The -01 grant (ADR-0072 D3, D5): its fields at -65538 must hash to the
		// signed payload, and its receipts ride at 394.
		({ grant, receipts } = await decodeForestrieGrantCose(decodeGrantBase64(parentGrantB64)));
	} catch (err) {
		checks.push({ name: 'parent-grant', ok: false, detail: `undecodable: ${err}` });
		return done(false);
	}
	const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
	const authorityLogId = bytesToUuid(grant.logId);
	const bit = requiresChildPaymentFlags(grant.grant);
	checks.push({
		name: 'parent-policy',
		ok: true,
		detail: bit
			? `parent ${authorityLogId} carries requiresChildPayment (flags ${hex(grant.grant)})`
			: `parent ${authorityLogId} has NO payment policy (flags ${hex(grant.grant)})`
	});

	// The completed grant carries its own inclusion receipt, one, at 394. The
	// decoder drops elements that are not byte strings, so count the raw array.
	const at394 = readUnprotectedHeader(readStatementEnvelope(decodeGrantBase64(parentGrantB64))).get(
		394
	);
	const count = Array.isArray(at394) ? at394.length : 0;
	if (count !== 1 || receipts.length !== 1) {
		checks.push({
			name: 'parent-receipt',
			ok: false,
			detail: `grant carries ${count} receipts at 394; a Forestrie grant carries exactly one`
		});
		return done(bit, authorityLogId);
	}
	try {
		const result = await verifyGrantReceiptOfflineWithKeys({
			receiptCbor: receipts[0]!,
			grant,
			trustKeys: [await importEs256PublicKeyFromGrantDataXy64(rootPublicKeyXY)]
		});
		checks.push({
			name: 'parent-receipt',
			ok: result.ok,
			detail: result.ok
				? 'inclusion receipt verifies under the forest root key'
				: `${result.stage}: ${result.reason ?? 'failed'}`
		});
	} catch (err) {
		checks.push({ name: 'parent-receipt', ok: false, detail: String(err) });
	}
	return done(bit, authorityLogId);
}

/**
 * Offline verification of the USER's leaf (O4 separate mode, M5): the signed
 * envelope registered under `grant_user` on a log OWNED by the user's wallet
 * key or passkey. One receipt-verify call per shape, over the exact registered
 * bytes; nothing is hashed or looked up here:
 *
 *  - 20-byte wallet address (KS256): `verifyReceiptOfflineWithKeys` with the
 *    address as a known log key. receipt-verify resolves the label-1000
 *    delegation certificate under it (ecrecover), checks the certificate's
 *    coverage and validity against the leaf, verifies the receipt under the
 *    delegated sealer key, and checks inclusion of the entry's entry-digest
 *    (ADR-0072 D2) at the idtimestamp the receipt carries (D1).
 *  - 64-byte P-256 x‖y, no endorsement (Phase 4a, browser-held ES256 root):
 *    the same call with the root as the ES256 trust key.
 *  - 64-byte P-256 x‖y, with an endorsement (passkey custody): receipt-verify's
 *    `verifyEndorsedLeaf`, the SINGLE offline path: root → endorsement (the
 *    entry's protected `kcwt`, protocol ADR-0071) → session key → leaf →
 *    window vs the receipted idtimestamp → inclusion of the exact bytes.
 *    Nothing verifies a session-signed leaf under the root, and nothing reads
 *    an endorsement from the export.
 *
 * Trust root = the user's wallet address or root key, exactly as the agent
 * leaf's root is the agent key ("known log key" rung, FOR-297).
 */
export async function verifyUserLeafReceipt(
	envelopeB64: string,
	userLeaf: UserLeafExport,
	/** 20-byte wallet address (KS256 rung) or 64-byte P-256 x‖y (ES256 rung). */
	userTrustRoot: Uint8Array | null
): Promise<WorkVerifyResult> {
	const checks: WorkCheck[] = [];
	const fail = (name: string, detail: string): WorkVerifyResult => {
		checks.push({ name, ok: false, detail });
		return { ok: false, checks };
	};

	if (userLeaf.state !== 'receipted' || !userLeaf.receiptB64) {
		checks.push({
			name: 'user-leaf',
			ok: true,
			detail: `skipped — user leaf is ${userLeaf.state}${userLeaf.error ? ` (${userLeaf.error})` : ''}, not verifiable yet`
		});
		return { ok: true, checks };
	}
	if (!userTrustRoot || (userTrustRoot.length !== 20 && userTrustRoot.length !== 64))
		return fail(
			'user-leaf',
			'no user trust root to anchor: need the 20-byte wallet address or the 64-byte root key'
		);

	const envelope = decodeBase64(envelopeB64);
	const receiptCbor = decodeBase64(userLeaf.receiptB64);
	// Not the export's entryId: the receipt supplies the idtimestamp (D1), so
	// that id is no longer an input to any check and is not named as verified.
	const entry = 'the user leaf';

	if (userTrustRoot.length === 64) {
		let endorsed: boolean;
		try {
			endorsed = envelopeEndorsement(envelope) !== null;
		} catch (err) {
			return fail('user-leaf-endorsed', `endorsement: endorsement_invalid (${err})`);
		}
		if (endorsed) {
			try {
				// UV is not required here: an offline verifier has no grant flag
				// in evidence (canopy enforced it at admission, ADR-0065 §4).
				const result = await verifyEndorsedLeaf(
					{ rootPublicKeyXY: userTrustRoot, statementCbor: envelope, receiptCbor },
					{ requireUserVerification: false }
				);
				checks.push({
					name: 'user-leaf-endorsed',
					ok: result.ok,
					detail: result.ok
						? `${entry} — passkey root endorses session key x ${[...result.sessionPublicKeyXY.slice(0, 8)].map((b) => b.toString(16).padStart(2, '0')).join('')}…, leaf at ${new Date(result.leafIdtimestampMs).toISOString()} inside [${new Date(result.nbf * 1000).toISOString()}, ${new Date(result.exp * 1000).toISOString()})`
						: `${result.stage}: ${result.reason}`
				});
			} catch (err) {
				checks.push({ name: 'user-leaf-endorsed', ok: false, detail: String(err) });
			}
			return { ok: checks.every((c) => c.ok), checks };
		}
	}

	try {
		const result = await verifyReceiptOfflineWithKeys({
			receiptCbor,
			statement: envelope,
			trustKeys: [await knownLogKeyFromBytes(userTrustRoot)]
		});
		checks.push({
			name: 'user-leaf-receipt',
			ok: result.ok,
			detail: result.ok
				? `${entry} under the user's ${userTrustRoot.length === 20 ? 'wallet' : 'root key'}`
				: `${result.stage}: ${result.reason ?? 'failed'}`
		});
	} catch (err) {
		checks.push({ name: 'user-leaf-receipt', ok: false, detail: String(err) });
	}
	return { ok: checks.every((c) => c.ok), checks };
}
