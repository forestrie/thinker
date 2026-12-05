/**
 * Log id deploy vars (ADR-0076, V43): a log id is a UUID padded on the left,
 * so a 32-byte value is admitted only when its high 16 bytes are zero. The
 * vars feed URLs and grant fields, so a value with a non-zero high half must
 * stop at configuration time, not surface as a grant the lane refuses.
 */
import { describe, expect, it } from 'vitest';
import { parseLogIdVar } from '../src/forestrie/log-id.ts';

const UUID = '3d7188d0-94a0-5560-965c-eaf2d1d683f0';
const HEX16 = '3d7188d094a05560965ceaf2d1d683f0';

describe('parseLogIdVar', () => {
	it('returns a canonical UUID unchanged', () => {
		expect(parseLogIdVar('ROOT_LOG_ID', UUID)).toBe(UUID);
	});

	it('normalises 32 hex characters (a bare UUID) to the dashed form', () => {
		expect(parseLogIdVar('ROOT_LOG_ID', HEX16.toUpperCase())).toBe(UUID);
	});

	it('admits a 32-byte value whose high 16 bytes are zero, as the UUID', () => {
		expect(parseLogIdVar('ROOT_LOG_ID', '0'.repeat(32) + HEX16)).toBe(UUID);
	});

	it('refuses a 32-byte value with a non-zero high half', () => {
		const high = '00'.repeat(15) + '01';
		expect(() => parseLogIdVar('AGENT_AUTH_LOG_ID', high + HEX16)).toThrow(
			/AGENT_AUTH_LOG_ID.*high 16 bytes/
		);
	});

	it('refuses a right-padded value (UUID first, zeros after)', () => {
		expect(() => parseLogIdVar('USER_AUTH_LOG_ID', HEX16 + '0'.repeat(32))).toThrow(
			/USER_AUTH_LOG_ID.*high 16 bytes/
		);
	});

	it.each(['', 'not-a-uuid', 'zz'.repeat(16), '0x' + HEX16, HEX16 + 'ab'])(
		'refuses %j',
		(value) => {
			expect(() => parseLogIdVar('FORESTRIE_ROOT_LOG_ID', value)).toThrow(/FORESTRIE_ROOT_LOG_ID/);
		}
	);
});
