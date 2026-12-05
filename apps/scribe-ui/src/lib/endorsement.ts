/**
 * Session-key endorsement window state (plan-2608-14 3.2, ADR-0065 §3, as
 * protocol ADR-0071 amends it): the passkey's endorsement of this browser's
 * per-turn signing key is no longer "one gesture, ever" — it is a CWT with a
 * validity window (default 7 days) that canopy admission and every offline
 * verifier enforce against the leaf's receipted time. The token carries the
 * window as NumericDate seconds, `nbf` inclusive and `exp` exclusive; the
 * countdown below works in milliseconds, so `exp` arrives here as `exp * 1000`. So, like the sealing lease, the countdown is surfaced and
 * re-endorsement is scheduled BEFORE the window lapses: a turn signed inside
 * the last day of the window would still be admitted, but a re-endorsement
 * costs one passkey gesture and the turn itself is a user activation, so
 * the gesture rides on the click that sends it.
 *
 * Pure functions of numbers — the tripwire is the same as `lease.ts`: never
 * let receipts silently stall at expiry.
 */
import { DEFAULT_ENDORSEMENT_WINDOW_SECONDS } from '@forestrie/think-scribe/forestrie/passkey';

export { DEFAULT_ENDORSEMENT_WINDOW_SECONDS };

/**
 * `nbf` is back-dated by this much so a browser clock slightly BEHIND
 * canopy's still produces an endorsement canopy sees as already valid
 * (canopy tolerates 5 minutes the OTHER way — a fast browser — via its
 * `nbf` skew, ADR-0065 §4).
 */
export const ENDORSEMENT_NBF_BACKDATE_SECONDS = 60;

/** Re-endorse when less than this remains (1 day of a 7-day window). */
export const ENDORSEMENT_RENEW_WINDOW_MS = 24 * 60 * 60 * 1000;

/** A token's window, NumericDate seconds: `nbf` inclusive, `exp` exclusive. */
export interface EndorsementWindowSeconds {
	nbf: number;
	exp: number;
}

/** The window for a fresh endorsement minted at `nowMs`. */
export function newEndorsementWindow(
	nowMs: number,
	windowSeconds: number = DEFAULT_ENDORSEMENT_WINDOW_SECONDS
): EndorsementWindowSeconds {
	if (!Number.isSafeInteger(windowSeconds) || windowSeconds <= 0)
		throw new Error('endorsement window must be a positive integer number of seconds');
	const nowSeconds = Math.floor(nowMs / 1000);
	return {
		nbf: Math.max(0, nowSeconds - ENDORSEMENT_NBF_BACKDATE_SECONDS),
		exp: nowSeconds + windowSeconds
	};
}

export type EndorsementPhase =
	/** No endorsement recorded (never endorsed, or a pre-ADR-0065 record). */
	| 'unknown'
	/** Comfortable runway. */
	| 'active'
	/** Inside the renewal window — the next turn re-endorses. */
	| 'expiring'
	/** Past `exp`: canopy refuses leaves until re-endorsed. */
	| 'expired';

/**
 * @param expiresAtMs the token's `exp` in milliseconds. `exp` is exclusive
 *   (ADR-0071 §3): at that instant the endorsement has lapsed.
 */
export function endorsementPhase(expiresAtMs: number | null, nowMs: number): EndorsementPhase {
	if (expiresAtMs === null || !Number.isFinite(expiresAtMs)) return 'unknown';
	const remaining = expiresAtMs - nowMs;
	if (remaining <= 0) return 'expired';
	if (remaining <= ENDORSEMENT_RENEW_WINDOW_MS) return 'expiring';
	return 'active';
}

/** Should the next turn carry a FRESH endorsement (one passkey gesture)? */
export function needsReendorsement(expiresAtMs: number | null, nowMs: number): boolean {
	return endorsementPhase(expiresAtMs, nowMs) !== 'active';
}

/** "6d 5h" / "5h 59m" / "12m" / "under a minute" — coarse on purpose. */
export function endorsementRemainingLabel(expiresAtMs: number, nowMs: number): string {
	const remaining = Math.max(0, expiresAtMs - nowMs) / 1000;
	const days = Math.floor(remaining / 86_400);
	const hours = Math.floor((remaining % 86_400) / 3600);
	const minutes = Math.floor((remaining % 3600) / 60);
	if (days > 0) return `${days}d ${hours}h`;
	if (hours > 0) return `${hours}h ${minutes}m`;
	if (minutes > 0) return `${minutes}m`;
	return 'under a minute';
}
