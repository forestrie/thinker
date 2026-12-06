/**
 * A real, signed -01 receipt of inclusion for a single-leaf log, built the way
 * the protocol vectors build theirs (protocol ADR-0072 D1, D9, D10): the leaf
 * is `leafValue(mmrIndex, ts-leaf-data, entry-digest)`, the proof's path is
 * empty so the leaf is the peak, and the sealer signs the peak with the receipt
 * detached. It needs no lane, so tests can run the WHOLE receipt check —
 * entry-digest, leaf, signature — rather than stop before it.
 */
import { COSE_LABEL_VDS, encodeSigStructure } from '@forestrie/encoding';
import { normalizeEs256SignatureLowS } from '@forestrie/delegation-cose';
import { leafValue, type Hasher } from '@forestrie/merklelog';
import { encodeInclusionReceipt, encodeTsLeafData } from '@forestrie/receipt-verify';
import { cborEncode } from '../../src/forestrie/cbor.ts';

function subtleHasher(): Hasher {
	let chunks: Uint8Array[] = [];
	return {
		reset() {
			chunks = [];
		},
		update(data: Uint8Array) {
			chunks.push(data);
		},
		async digest() {
			const buf = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
			let off = 0;
			for (const c of chunks) {
				buf.set(c, off);
				off += c.length;
			}
			chunks = [];
			return new Uint8Array(await crypto.subtle.digest('SHA-256', buf as BufferSource));
		}
	};
}

/** The snowflake idtimestamp whose time component is `unixMs`. */
export function idtimestampForUnixMs(unixMs: number): bigint {
	return (BigInt(unixMs) - ((1n << 40n) - 1n)) << 24n;
}

/**
 * The receipt for a leaf whose entry-digest is `entryDigest`, sequenced at
 * `unixMs`, signed by `sealer` (the log owner's key, trusted directly: the
 * known-log-key rung). `extras` are unprotected-header entries of the receipt,
 * such as `{1000: cert}`, the delegation certificate a wallet-owned log carries.
 */
export async function signedReceipt(
	entryDigest: Uint8Array,
	sealer: CryptoKeyPair,
	unixMs: number,
	extras: Record<number, unknown> = {}
): Promise<Uint8Array> {
	const tsLeafData = encodeTsLeafData(idtimestampForUnixMs(unixMs));
	const peak = await leafValue(subtleHasher(), 0n, tsLeafData, entryDigest);
	// {1: alg ES256, 395: vds 3 (MMR)}, the -01 receipt protected header.
	const protectedHeader = cborEncode(
		new Map<number, number>([
			[1, -7],
			[COSE_LABEL_VDS, 3]
		])
	);
	const raw = new Uint8Array(
		await crypto.subtle.sign(
			{ name: 'ECDSA', hash: 'SHA-256' },
			sealer.privateKey,
			encodeSigStructure(protectedHeader, new Uint8Array(0), peak) as BufferSource
		)
	);
	return encodeInclusionReceipt({
		protectedHeader,
		extras: new Map(Object.entries(extras).map(([label, value]) => [Number(label), value])),
		proofs: [{ mmrIndex: 0n, path: [], tsLeafData }],
		signature: normalizeEs256SignatureLowS(raw)
	});
}
