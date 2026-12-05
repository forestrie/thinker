/**
 * The authority's three log id deploy vars, checked as one (ADR-0076, V43):
 * UUIDs padded on the left, refused when a 32-byte value's high 16 bytes are
 * not zero. The check itself is think-scribe's `parseLogIdVar`, shared with
 * the scribe worker and `scripts/grant-authority.mjs`.
 */
import { parseLogIdVar } from '@forestrie/think-scribe/forestrie/log-id';

export interface LogIdEnv {
	ROOT_LOG_ID: string;
	AGENT_AUTH_LOG_ID: string;
	USER_AUTH_LOG_ID: string;
}

export interface LogIds {
	rootLogId: string;
	agentAuthLogId: string;
	userAuthLogId: string;
}

/** @throws naming the var, when a value is not a UUID padded on the left */
export function resolveLogIds(env: LogIdEnv): LogIds {
	return {
		rootLogId: parseLogIdVar('ROOT_LOG_ID', env.ROOT_LOG_ID),
		agentAuthLogId: parseLogIdVar('AGENT_AUTH_LOG_ID', env.AGENT_AUTH_LOG_ID),
		userAuthLogId: parseLogIdVar('USER_AUTH_LOG_ID', env.USER_AUTH_LOG_ID)
	};
}
