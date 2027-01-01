#!/usr/bin/env bash
# sync-deploy-config.sh — write the secrets and variables that
# `.github/workflows/deploy.yml` reads into Doppler, from the provisioned
# instance.
#
#   bash scripts/sync-deploy-config.sh dev
#   bash scripts/sync-deploy-config.sh stage --dry-run
#   bash scripts/sync-deploy-config.sh dev --rotate DEMO_PASSWORD
#
# Doppler project thinker-forestrie is the source of truth. Its config `dev`
# syncs to this repo's GitHub environment `dev` (Lane A), and `stg` to `stage`
# (Lane B). Doppler pushes every change, unmasked values as GitHub variables
# and masked ones as secrets, and deletes from GitHub whatever is deleted in
# Doppler. So change values here or in Doppler, never with `gh variable set`
# or `gh secret set`: the next sync overwrites a GitHub value whose name
# Doppler also holds.
#
# A new environment needs its Doppler config and GitHub sync created once, in
# Doppler. Run this after `provision.sh <env> config` (or `restore`). It is
# idempotent:
# re-running never changes a generated secret, so it is safe to run after a
# re-provision to pick up new log ids.
#
# ## Where each value comes from
#
# | source                  | holds                                              |
# |-------------------------|----------------------------------------------------|
# | `config/instance.jsonc` | the provisioned forest's public identifiers, and   |
# |                         | the lane it lives on                               |
# | `.provision/`           | the authority key, and the two parent auth grants  |
# | Doppler references      | the account-level secrets (Anthropic, Cloudflare,  |
# |                         | the coordinator operator token), as references to  |
# |                         | the configs that own them                          |
# | generated here          | per-environment randoms that exist nowhere else    |
#
# ## Generated randoms are written ONCE
#
# If the name is present we leave it alone. Rotating is deliberate and
# per-name, because two of them are destructive:
#
#   SCRIBE_KEK      wraps every Scribe DO's stored signing key. Rotating it
#                   makes all of them undecryptable — every agent identity in
#                   that environment is lost.
#   KMS_SEED_SECRET derives the agent kid. Rotating it changes the kid, which
#                   invalidates every pre-issued grant against the old one.
#
# DEMO_PASSWORD, SESSION_HMAC_SECRET and GRANT_AUTHORITY_TOKEN are safe to
# rotate — the cost is logged-out sessions and a redeploy.
#
# "Present" means present in Doppler or in GitHub. An environment set up
# before Doppler holds its randoms in GitHub only, and GitHub never gives a
# secret's value back, so they cannot be copied into Doppler. Doppler's sync
# leaves alone a GitHub secret whose name it does not hold, and this script
# never writes such a name to Doppler: that would replace the GitHub value.
# It stays GitHub-only until rotated, and rotating moves it into Doppler.
set -euo pipefail
cd "$(dirname "$0")/.."

REPO="${REPO:-forestrie/thinker}"
DOPPLER_PROJECT=thinker-forestrie

# Each account-level secret is a reference to the config that owns it, so a
# rotation there reaches the deploy without this script. Doppler refuses a
# reference to a reference, so each names the value's origin.
# shellcheck disable=SC2016  # Doppler expands these, not the shell
REFERENCES=(
	'ANTHROPIC_API_KEY=${anthropic.dev.API_KEY}'
	'CLOUDFLARE_API_TOKEN=${forest-platform.dev.CLOUDFLARE_API_TOKEN_VALUE}'
	'CLOUDFLARE_ACCOUNT_ID=${forest-platform.dev.CLOUDFLARE_ACCOUNT_ID}'
	'COORDINATOR_APP_TOKEN=${canopy.dev.COORDINATOR_APP_TOKEN}'
)

ENVIRONMENT=""
DRY_RUN=0
ROTATE=()

while [ $# -gt 0 ]; do
	case "$1" in
	--dry-run) DRY_RUN=1 ;;
	--rotate)
		ROTATE+=("$2")
		shift
		;;
	-h | --help)
		sed -n '2,55p' "$0"
		exit 0
		;;
	dev | stage) ENVIRONMENT="$1" ;;
	*)
		echo "sync-deploy-config.sh: unknown argument '$1'" >&2
		exit 2
		;;
	esac
	shift
done

[ -n "$ENVIRONMENT" ] || {
	echo "usage: sync-deploy-config.sh <dev|stage> [--dry-run] [--rotate NAME]" >&2
	exit 2
}
case "$ENVIRONMENT" in
dev) DOPPLER_CONFIG=dev ;;
stage) DOPPLER_CONFIG=stg ;;
esac
TARGET="doppler $DOPPLER_PROJECT/$DOPPLER_CONFIG"

say() { printf '%s\n' "$*" >&2; }

# ---------------------------------------------------------------- preflight --
# Report every missing prerequisite at once. Discovering them one failed command
# at a time, each after a slow network call, is the thing that makes this kind
# of script hateful to use.
missing=()
command -v gh >/dev/null || missing+=("gh (GitHub CLI)")
command -v doppler >/dev/null || missing+=("doppler")
command -v jq >/dev/null || missing+=("jq")
command -v node >/dev/null || missing+=("node")
command -v openssl >/dev/null || missing+=("openssl")
[ -f config/instance.jsonc ] || missing+=("config/instance.jsonc (run provision.sh $ENVIRONMENT restore)")
[ -f .provision/environment ] || missing+=(".provision/environment (run provision.sh $ENVIRONMENT restore)")
[ -f .provision/authority.es256.pem ] || missing+=(".provision/authority.es256.pem")
[ -f .provision/agent-auth-grant.b64 ] || missing+=(".provision/agent-auth-grant.b64")
[ -f .provision/user-auth-grant.b64 ] || missing+=(".provision/user-auth-grant.b64")
if [ ${#missing[@]} -gt 0 ]; then
	say "sync-deploy-config.sh: missing prerequisites:"
	printf '  - %s\n' "${missing[@]}" >&2
	exit 1
fi
provisioned_for=$(cat .provision/environment)
[ "$provisioned_for" = "$ENVIRONMENT" ] || {
	say "sync-deploy-config.sh: this checkout's .provision/ belongs to $provisioned_for, not $ENVIRONMENT"
	exit 1
}
gh auth status >/dev/null 2>&1 || {
	say "sync-deploy-config.sh: gh is not authenticated — run 'gh auth login'"
	exit 1
}

# ------------------------------------------------------------------ sources --
# instance.jsonc is JSONC; strip comments before jq sees it. The pattern is
# anchored to line-start deliberately — an unanchored `//` also matches the
# scheme separator in every https:// value in the file.
INSTANCE=$(sed 's,^[[:space:]]*//.*$,,' config/instance.jsonc)
inst() { printf '%s' "$INSTANCE" | jq -r "$1 // empty"; }

R=$(inst '.R')
AGENT_AUTH_LOG_ID=$(inst '.agentAuthLogId')
USER_AUTH_LOG_ID=$(inst '.userAuthLogId')
ROOT_PUBLIC_KEY_XY=$(inst '.rootPublicKeyXY')
FORESTRIE_BASE_URL=$(inst '.forestrieBaseUrl')
COORDINATOR_URL=$(inst '.coordinatorUrl')
GRANT_USER_AUTHORITY=$(inst '.grants.userAuthority')

for pair in "R:$R" "agentAuthLogId:$AGENT_AUTH_LOG_ID" "userAuthLogId:$USER_AUTH_LOG_ID" \
	"rootPublicKeyXY:$ROOT_PUBLIC_KEY_XY" "forestrieBaseUrl:$FORESTRIE_BASE_URL" \
	"coordinatorUrl:$COORDINATOR_URL" "grants.userAuthority:$GRANT_USER_AUTHORITY"; do
	case "$pair" in
	*:) # empty value
		say "sync-deploy-config.sh: config/instance.jsonc has no ${pair%%:*} — re-run provision.sh $ENVIRONMENT config"
		exit 1
		;;
	esac
done

# Both parent grants come from .provision/ rather than instance.jsonc, because
# instance.jsonc's `grants.agent` is empty in the W4b.1 two-parent shape while
# .provision/ always carries both. One source, no divergence.
AGENT_AUTH_GRANT_B64=$(tr -d '\n' <.provision/agent-auth-grant.b64)
USER_AUTH_GRANT_B64=$(tr -d '\n' <.provision/user-auth-grant.b64)

# The authority holds K(L) as a JWK, not the PEM: a JWK carries both key halves
# in one string, and the sealing delegation needs an extractable public half that
# a PKCS#8 private key cannot give back. Same conversion scripts/authority.sh
# does for local dev, so local and deployed hold the identical key material.
AUTHORITY_ES256_JWK=$(node -e '
	const { createPrivateKey } = require("node:crypto");
	const pem = require("node:fs").readFileSync(process.argv[1], "utf8");
	process.stdout.write(JSON.stringify(createPrivateKey(pem).export({ format: "jwk" })));
' .provision/authority.es256.pem)

in_doppler=$(doppler secrets --only-names --json --project "$DOPPLER_PROJECT" \
	--config "$DOPPLER_CONFIG" 2>/dev/null | jq -r 'keys[]') || {
	say "sync-deploy-config.sh: cannot read $TARGET (authenticate with 'doppler login')"
	exit 1
}
# Fails closed: without this list a GitHub-only secret looks absent, and
# generating it into Doppler would replace the value GitHub holds.
in_github=$(gh secret list --env "$ENVIRONMENT" --repo "$REPO" --json name -q '.[].name') || {
	say "sync-deploy-config.sh: cannot list $REPO environment '$ENVIRONMENT' secrets, so it"
	say "cannot tell which generated secrets GitHub already holds. Nothing was written."
	exit 1
}

listed() { printf '%s\n' "$1" | grep -qx "$2"; }
wants_rotate() {
	local n
	for n in ${ROTATE+"${ROTATE[@]}"}; do [ "$n" = "$1" ] && return 0; done
	return 1
}

# Variables are gathered and written in one call, so Doppler syncs once.
VARS=()
set_var() {
	say "  var    $1"
	VARS+=("$1=$2")
}

# Only when absent: an operator's value survives a re-sync.
set_var_once() {
	if listed "$in_doppler" "$1"; then
		say "  var    $1 (already set — left alone)"
		return
	fi
	set_var "$1" "$2"
}

# A secret's value goes in on stdin, never on the command line.
set_secret() {
	say "  secret $1"
	if [ "$DRY_RUN" = 1 ]; then
		say "  would: doppler secrets set $1 --visibility masked (value on stdin)"
	else
		printf '%s' "$2" | doppler secrets set "$1" --project "$DOPPLER_PROJECT" \
			--config "$DOPPLER_CONFIG" --visibility masked --silent >/dev/null
	fi
}

# A generated secret is written once and then left alone forever, unless named
# in --rotate. `$3` is the destructive-rotation warning, empty when there is
# none; a non-empty warning forces an interactive confirm.
set_generated() {
	local name="$1" value="$2" danger="${3:-}" present=""
	listed "$in_doppler" "$name" && present="Doppler"
	[ -z "$present" ] && listed "$in_github" "$name" && present="GitHub only"
	if [ -n "$present" ] && ! wants_rotate "$name"; then
		say "  secret $name (already set in $present — left alone)"
		return
	fi
	if [ -n "$present" ] && [ -n "$danger" ]; then
		say ""
		say "  !! rotating $name in '$ENVIRONMENT' is DESTRUCTIVE:"
		say "     $danger"
		read -r -p "     type the environment name to confirm: " confirm </dev/tty
		[ "$confirm" = "$ENVIRONMENT" ] || {
			say "     skipped."
			return
		}
	fi
	set_secret "$name" "$value"
}

# --------------------------------------------------------------- environment --
say ""
suffix=""
[ "$DRY_RUN" = 1 ] && suffix=" (dry run)"
say "writing $TARGET, which Doppler syncs to $REPO environment '$ENVIRONMENT'$suffix"

say ""
say "variables (non-secret: public identifiers and behaviour switches)"

# --- scribe-worker ---------------------------------------------------------
set_var FORESTRIE_BASE_URL "$FORESTRIE_BASE_URL"
set_var FORESTRIE_ROOT_LOG_ID "$R"
set_var FORESTRIE_ROOT_PUBLIC_KEY_XY "$ROOT_PUBLIC_KEY_XY"
set_var DELEGATION_COORDINATOR_URL "$COORDINATOR_URL"
set_var KNOWN_SEALER_KEY "${KNOWN_SEALER_KEY:-z1YarLKXrsRe5egrwrFfbeYadd9lOqplKxbRuMGymHUOSY7YAfdOhhPWb3H72TrPMiMLw0CBMpDPXUGMEvbkOQ==}"
set_var GRANT_USER_AUTHORITY "$GRANT_USER_AUTHORITY"
# kms-seed (C3) rather than do-resident: the kid is derivable offline, which is
# what lets the authority pre-issue the agent grant (O5).
set_var KEY_PROVIDER kms-seed
set_var AGENT_KEY_EPOCH 1
# separate (M5/O4): the user's envelope is registered as its OWN leaf rather
# than only riding inside the agent's, so "the user said this" is independently
# receipted. The demo's whole point — do not flip this to embed.
set_var ATTESTATION_MODE separate
# Haiku 4.5 at $1/$5 against Sonnet 5's $3/$15. 200K context is ample here.
set_var MODEL_ID claude-haiku-4-5

# Daily turn caps bound how much the shared demo can spend on Anthropic per day.
# The global cap is the real bound (free identities mean a per-user cap alone
# can't stop spend); the per-user cap is only fairness. The worker falls back to
# code defaults if these are unset, but deploy.yml preflight requires them.
set_var DEMO_DAILY_TURN_CAP "${DEMO_DAILY_TURN_CAP:-500}"
set_var DEMO_USER_DAILY_TURN_CAP "${DEMO_USER_DAILY_TURN_CAP:-50}"

# DEMO_GATE is deliberately ABSENT here. `off` opens the demo gate and makes the
# environment public, which is an operator decision about a specific
# environment at a specific moment — not a property of a synced baseline. Set
# it in Doppler by hand and delete it there by hand:
#   doppler secrets set DEMO_GATE=off -p thinker-forestrie -c dev --visibility unmasked
#   doppler secrets delete DEMO_GATE -p thinker-forestrie -c dev
# This script never touches it, so a hand-set value survives a re-sync.

# deploy.yml's kill switch, also an operator's: set only when absent. Each
# environment has its own provisioned forest, so both start enabled.
set_var_once ENABLE_DEPLOY true

# GRANT_AUTHORITY_URL is deliberately ABSENT. The worker reaches the authority
# over the AUTHORITY service binding and passes binding.fetch as the client's
# fetchImpl, so there is no URL to configure — or to leak.
#
# DEV_AUTH is deliberately ABSENT and must never be added: it enables
# `dev:0x…` bearer tokens, which would make the whole demo impersonatable.

# --- grant-authority -------------------------------------------------------
set_var ROOT_LOG_ID "$R"
set_var AGENT_AUTH_LOG_ID "$AGENT_AUTH_LOG_ID"
set_var USER_AUTH_LOG_ID "$USER_AUTH_LOG_ID"
set_var AGENT_AUTH_GRANT_B64 "$AGENT_AUTH_GRANT_B64"
set_var USER_AUTH_GRANT_B64 "$USER_AUTH_GRANT_B64"
set_var USER_GRANT_BATCH_TURNS 16

# --- scribe-ui -------------------------------------------------------------
# The browser reaches the coordinator through the worker's same-origin
# /coordinator proxy — canopy's coordinator serves no CORS headers, so a direct
# cross-origin fetch fails ("TypeError: Failed to fetch"). The PUBLIC
# (browser-facing) value is therefore the proxy PATH, not the raw origin; the
# worker's own DELEGATION_COORDINATOR_URL (above) is the proxy target.
set_var PUBLIC_DELEGATION_COORDINATOR_URL "/coordinator"
set_var PUBLIC_KNOWN_SEALER_KEY "${KNOWN_SEALER_KEY:-z1YarLKXrsRe5egrwrFfbeYadd9lOqplKxbRuMGymHUOSY7YAfdOhhPWb3H72TrPMiMLw0CBMpDPXUGMEvbkOQ==}"
# PUBLIC_SCRIBE_BASE is deliberately ABSENT: unset is what selects same-origin,
# and same-origin is what makes the scribe worker the single public front door.

# --- deploy.yml's smoke job -------------------------------------------------
# The account's workers.dev zone. deploy.yml derives the front-door URL from
# this rather than scraping wrangler's stdout: the deploy job holds secrets, and
# GitHub silently drops job outputs containing a secret value, so a job in that
# position must not be the channel for anything downstream needs. Deriving it
# also means smoke asserts against the URL we INTENDED.
set_var WORKERS_DEV_ZONE "${WORKERS_DEV_ZONE:-robinbryce.workers.dev}"

if [ "$DRY_RUN" = 1 ]; then
	say "  would: doppler secrets set <${#VARS[@]} variables> --visibility unmasked"
else
	doppler secrets set "${VARS[@]}" --project "$DOPPLER_PROJECT" \
		--config "$DOPPLER_CONFIG" --visibility unmasked --silent >/dev/null
fi

say ""
say "references (to the account-level secrets' own configs)"
for ref in "${REFERENCES[@]}"; do
	say "  secret ${ref%%=*} -> ${ref#*=}"
done
if [ "$DRY_RUN" = 1 ]; then
	say "  would: doppler secrets set <${#REFERENCES[@]} references> --visibility masked"
else
	doppler secrets set "${REFERENCES[@]}" --project "$DOPPLER_PROJECT" \
		--config "$DOPPLER_CONFIG" --visibility masked --silent >/dev/null
fi

say ""
say "secrets from .provision (overwritten on every run — .provision is its"
say "source of truth, so drift means it moved)"
set_secret AUTHORITY_ES256_JWK "$AUTHORITY_ES256_JWK"

say ""
say "generated secrets (written once; --rotate NAME to replace)"
set_generated SESSION_HMAC_SECRET "$(openssl rand -base64 32)" ""
set_generated GRANT_AUTHORITY_TOKEN "$(openssl rand -hex 32)" ""
set_generated DEMO_PASSWORD "$(openssl rand -base64 12 | tr -d '/+=' | cut -c1-12)" ""
set_generated SCRIBE_KEK "$(openssl rand -base64 32)" \
	"SCRIBE_KEK wraps every Scribe DO's stored signing key. Every agent identity in '$ENVIRONMENT' becomes undecryptable."
set_generated KMS_SEED_SECRET "$(openssl rand -base64 32)" \
	"KMS_SEED_SECRET derives the agent kid. Every grant pre-issued against the current kid stops matching."

say ""
if [ "$DRY_RUN" = 1 ]; then
	say "dry run — nothing was written."
else
	say "done. Doppler syncs $TARGET to GitHub. Inspect with:"
	say "  doppler secrets --only-names -p $DOPPLER_PROJECT -c $DOPPLER_CONFIG"
	say "  gh variable list --env $ENVIRONMENT --repo $REPO"
	say "  gh secret list   --env $ENVIRONMENT --repo $REPO"
	say "The demo password, when Doppler holds it:"
	say "  doppler secrets get DEMO_PASSWORD -p $DOPPLER_PROJECT -c $DOPPLER_CONFIG --plain"
fi
