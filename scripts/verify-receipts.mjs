// verify-receipts — offline receipt verification (Auditor stand-in, plan §2
// T8). Pulls the Scribe's receipt export (or reads a saved one) and verifies
// every receipted work unit with the log absent:
//
//   user-envelope       the user's signature over their input COMMITMENT —
//                       ES256 under the export's user root key (Phase 4a) or,
//                       under passkey custody, under the session key the
//                       leaf's OWN protected-kcwt endorsement names (protocol
//                       ADR-0071) —
//                       or legacy KS256 recovered against the wcc-1 principal
//   statement-signature the agent's ES256 COSE Sign1 over the work statement
//   receipt             inclusion proof + sealed checkpoint + delegation cert
//                       under the known log key (@forestrie/receipt-verify),
//                       against the statement's entry-digest (ADR-0072 D2);
//                       the idtimestamp is the receipt's own (D1)
//   work-binding        workId = H(envelope); the statement names it
//   input-binding       (proof bundles only) the holder's plaintext opens the
//                       envelope's H(nonce ‖ input) commitment
//   user-leaf-*         (O4 separate mode, M5) the envelope's OWN leaf on the
//                       user's log: one receipt-verify call under the wallet
//                       address or the root key; or, for an endorsed leaf,
//                       receipt-verify's single rung root → endorsement →
//                       session key → leaf → window vs the receipted
//                       idtimestamp → inclusion (ADR-0071 §4)
//   transcript-binding  H(salt ‖ the DO's currently-claimed output) = committed
//                       outputHash — the check the tamper beat breaks
//
// Since Phase D the log holds commitments, not words: a plain `/receipts`
// export proves WHAT HAPPENED, and a proof bundle exported from the browser
// (which carries the user's own `input` openings) additionally proves WHAT WAS
// SAID. Both verify with the service switched off.
//
// Trust root = the agent's public key ("known log key", FOR-297). Default is
// the key the export itself reports — fine for the demo loop, but a real
// auditor passes --known-log-key with a value obtained at enrolment time.
//
// Usage:
//   verify-receipts.sh --url http://localhost:8787/agents/scribe/user-0x… \
//                      --token <wcc-1 bearer> [--out dir] [--known-log-key hex|b64]
//   verify-receipts.sh --export receipts.json [--known-log-key hex|b64]
//   … [--work <workId>]   verify a single work unit from the export
//
// Node >= 22.18 (imports the repo's TypeScript sources via type stripping).
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { verifyWorkReceipt } from '../packages/think-scribe/src/forestrie/receipt.ts';
import {
	COSE_ALG_ES256,
	userEnvelopeAlg,
	verifyUserEnvelope,
	verifyUserEnvelopeEs256
} from '../packages/think-scribe/src/forestrie/envelope.ts';
import {
	EndorsementAdmissionError,
	resolveEnvelopeSigner
} from '../packages/think-scribe/src/forestrie/admission.ts';

function die(msg) {
	console.error(`verify-receipts: ${msg}`);
	process.exit(2);
}

const args = process.argv.slice(2);
const opt = {};
for (let i = 0; i < args.length; i++) {
	const name = args[i];
	if (!name.startsWith('--')) die(`unexpected argument ${name}`);
	opt[name.slice(2)] = args[i + 1];
	i++;
}
if (!opt.url && !opt.export) die('need --url <agent url> (with --token) or --export <file>');

let exported;
if (opt.export) {
	exported = JSON.parse(readFileSync(opt.export, 'utf8'));
} else {
	if (!opt.token) die('--url needs --token <wcc-1 bearer>');
	const res = await fetch(`${opt.url.replace(/\/$/, '')}/receipts`, {
		headers: { Authorization: `Bearer ${opt.token}` }
	});
	if (!res.ok) die(`GET /receipts failed: HTTP ${res.status} ${await res.text()}`);
	exported = await res.json();
}

if (opt.out) {
	mkdirSync(opt.out, { recursive: true });
	writeFileSync(join(opt.out, 'receipts.json'), JSON.stringify(exported, null, 2));
}

function keyBytes(value) {
	if (/^[0-9a-f]{128}$/i.test(value)) return Uint8Array.from(Buffer.from(value, 'hex'));
	const raw = Buffer.from(value, 'base64');
	if (raw.length === 64) return Uint8Array.from(raw);
	die('known log key must be 64 bytes: 128 hex chars or base64');
}

let trustKey;
if (opt['known-log-key']) {
	trustKey = keyBytes(opt['known-log-key']);
} else {
	if (!exported.identity?.publicKeyXY)
		die('export carries no identity and no --known-log-key given');
	trustKey = keyBytes(exported.identity.publicKeyXY);
	console.log(
		'note: trusting the agent key reported by the export itself — a real auditor passes --known-log-key from enrolment'
	);
}

let works = exported.works ?? [];
if (opt.work) works = works.filter((w) => w.workId === opt.work);
const withOpenings = works.filter((w) => typeof w.input === 'string').length;
console.log(
	`${works.length} work unit(s) ${opt.work ? 'selected' : 'exported'} for principal ${exported.principal}`
);
console.log(
	withOpenings
		? `proof bundle: ${withOpenings} unit(s) carry the holder's own plaintext — input-binding is checked\n`
		: 'no plaintext openings in this export (the log holds only commitments) — input-binding not checked\n'
);

let receipted = 0;
let failed = 0;
for (const work of works) {
	const shortId = `${work.workId.slice(0, 16)}…`;
	if (work.state !== 'receipted') {
		console.log(
			`○ ${shortId} — ${work.state}${work.error ? ` (${work.error})` : ''}, not verifiable yet`
		);
		continue;
	}
	receipted++;

	// User trust root, by custody shape (plan-2608-13 Phase 4a): the export's
	// 64-byte browser root key when present, else the bound principal's wallet
	// address (KS256 legacy) — the same enrolment-time provenance caveat as
	// the agent key applies to both.
	const userRootXY =
		typeof exported.forestrie?.userRootPublicKeyXY === 'string' &&
		/^[0-9a-f]{128}$/i.test(exported.forestrie.userRootPublicKeyXY)
			? Uint8Array.from(Buffer.from(exported.forestrie.userRootPublicKeyXY, 'hex'))
			: null;
	const principalAddress =
		typeof exported.principal === 'string' && /^0x[0-9a-f]{40}$/i.test(exported.principal)
			? Uint8Array.from(Buffer.from(exported.principal.slice(2), 'hex'))
			: null;

	const checks = [];

	// Passkey custody (ADR-0065): the exported root is the passkey, and each
	// per-turn envelope carries the passkey's endorsement of its SESSION key
	// at protected kcwt. The signer chain is resolved from the LEAF BYTES — the
	// export's `userRootEndorsementB64` is display only and is never read
	// here. A broken endorsement fails the chain; there is no fall-back to
	// verifying a session-signed leaf under the root. The endorsement window
	// is checked in the user-leaf rung against the receipted idtimestamp.
	try {
		const envelope = Uint8Array.from(Buffer.from(work.envelopeB64, 'base64'));
		if (userEnvelopeAlg(envelope) === COSE_ALG_ES256) {
			if (!userRootXY)
				throw new Error('ES256 envelope but the export carries no 64-byte user root key');
			let signer;
			try {
				signer = await resolveEnvelopeSigner(envelope, {
					rootPublicKeyXY: userRootXY,
					requireUserVerification: false,
					clock: 'receipt-rung'
				});
			} catch (err) {
				if (err instanceof EndorsementAdmissionError)
					checks.push({ name: 'session-endorsement', ok: false, detail: err.reason });
				throw err;
			}
			if (signer.kind === 'endorsed')
				checks.push({
					name: 'session-endorsement',
					ok: true,
					detail: `leaf carries the passkey root's endorsement of session key x ${Buffer.from(signer.signerPublicKeyXY.slice(0, 8)).toString('hex')}… (window [${new Date(signer.nbf * 1000).toISOString()}, ${new Date(signer.exp * 1000).toISOString()}))`
				});
			const verified = await verifyUserEnvelopeEs256(envelope, signer.signerPublicKeyXY);
			checks.push({
				name: 'user-envelope',
				ok: true,
				detail: `signed by ${signer.kind === 'endorsed' ? 'endorsed session' : 'user root'} key x ${verified.kidHex.slice(0, 16)}…`
			});
		} else {
			const verified = await verifyUserEnvelope(envelope);
			const bound =
				typeof exported.principal !== 'string' ||
				verified.address.toLowerCase() === exported.principal.toLowerCase();
			checks.push({
				name: 'user-envelope',
				ok: bound,
				detail: bound
					? `signed by ${verified.address}`
					: `signer ${verified.address} is not the bound principal`
			});
		}
	} catch (err) {
		checks.push({ name: 'user-envelope', ok: false, detail: String(err) });
	}

	const result = await verifyWorkReceipt(work, trustKey, userRootXY ?? principalAddress);
	checks.push(...result.checks);

	const ok = checks.every((c) => c.ok);
	if (!ok) failed++;
	console.log(`${ok ? '✔' : '✘'} ${shortId}${work.entryId ? ` — entry ${work.entryId}` : ''}`);
	for (const check of checks)
		console.log(
			`    ${check.ok ? '✓' : '✗'} ${check.name}${check.detail ? ` — ${check.detail}` : ''}`
		);

	if (opt.out) {
		const stem = join(opt.out, work.workId.slice(0, 16));
		writeFileSync(`${stem}.statement.cose`, Buffer.from(work.statementB64, 'base64'));
		writeFileSync(`${stem}.receipt.cbor`, Buffer.from(work.receiptB64, 'base64'));
	}
}

if (!receipted) {
	console.log('\nno receipted work units to verify');
	process.exit(1);
}
if (failed) {
	console.log(`\n${failed}/${receipted} receipted work unit(s) DIVERGE from their receipts`);
	process.exit(1);
}
console.log(`\nall ${receipted} receipted work unit(s) verify offline`);
