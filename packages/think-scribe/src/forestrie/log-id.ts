/**
 * Log id deploy vars (protocol ADR-0076, V43): a log id is a 16-byte UUID
 * padded on the LEFT to 32 bytes on the wire, so the high 16 bytes of any
 * 32-byte form are zero. The deploy vars `ROOT_LOG_ID`, `AGENT_AUTH_LOG_ID`,
 * `USER_AUTH_LOG_ID` and `FORESTRIE_ROOT_LOG_ID` are read here and nowhere
 * else, so a hex value that is not such a UUID stops at configuration rather
 * than reaching a URL or a grant the lane then refuses.
 *
 * Accepted: a canonical UUID, 32 hex characters (the UUID without dashes),
 * or 64 hex characters (32 bytes) whose high 16 bytes are zero. The result
 * is always the canonical dashed UUID.
 */
import { bytesToUuid, uuidToBytes } from '@forestrie/encoding';

const CANONICAL_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEX = /^[0-9a-f]+$/i;
const ZERO_HIGH_HALF = '0'.repeat(32);

/**
 * @param name the deploy var's name, for the error
 * @throws when `value` is not a UUID left-padded to at most 32 bytes
 */
export function parseLogIdVar(name: string, value: string): string {
	const v = value.trim();
	if (CANONICAL_UUID.test(v)) return bytesToUuid(uuidToBytes(v));
	if (v.length === 32 && HEX.test(v)) return bytesToUuid(uuidToBytes(v));
	if (v.length === 64 && HEX.test(v)) {
		if (v.slice(0, 32) !== ZERO_HIGH_HALF)
			throw new Error(
				`${name} is a 32-byte log id whose high 16 bytes are not zero; a log id is a UUID padded on the left (ADR-0076)`
			);
		return bytesToUuid(uuidToBytes(v.slice(32)));
	}
	throw new Error(
		`${name} must be a UUID (or a 32-byte hex value with zero high 16 bytes), got ${JSON.stringify(value)}`
	);
}
