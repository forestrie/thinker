# thinker

Forestrie × Cloudflare "Think" demo — **the Scribe**: a per-user Think agent
that produces a tamper-evident, externally verifiable record of a conversation.
The user attests to their input; the agent attests to its own choices and
outputs. Both are committed to a pre-provisioned Forestrie log via SCRAPI.

Public, MIT — see [LICENSE](./LICENSE). This repo is **external to canopy**:
the agent is a registrant/writer against canopy's public APIs, never a sealer,
and everything it needs is public (the `@forestrie/*` packages on npm and the
SCRAPI endpoints any outside client can reach).

The normative documents this code cites by bare id — ADR-0064, ADR-0065,
ARC-0019, the receipt trust model and the conformance vectors — are public in
[forestrie/protocol](https://github.com/forestrie/protocol); other ids
(ADR-0008, ADR-0052, ADR-0063, ARC-0010, ARC-0023, ARC-0029) stay private and are cited by name only.

**What is this, really?** [SCRIBE.md](./SCRIBE.md) — the user-facing
functionality and value, and the Forestrie features the demo exercises,
each in their own words.

## Layout

```
packages/think-scribe/   @forestrie/think-scribe — the reusable Think extension
apps/scribe-worker/      thin Worker hosting the Scribe Durable Object
apps/scribe-ui/          SvelteKit chat + Forestrie proof panel (MU)
config/                  pre-provisioned instance wiring (see instance.example.jsonc)
scripts/                 provision.sh + provision-store.mjs (M2), sync-deploy-config.sh,
                         verify-receipts.sh + tamper.sh (M4),
                         authority.sh + derive-agent-kid.mjs (M5)
```

## Provisioning and deploy config

Each environment has its own univocity instance and forest: `dev` on Lane A,
`stage` on Lane B. Doppler project `thinker-forestrie` holds both halves:

| Config                           | Holds                                                                       | Synced to                             |
| -------------------------------- | --------------------------------------------------------------------------- | ------------------------------------- |
| `dev`, `stg`                     | the secrets and variables `deploy.yml` reads                                | GitHub environments `dev` and `stage` |
| `dev_provision`, `stg_provision` | every `.provision/` file: the root, authority and steward keys, grants, ids | nothing; the keys never reach GitHub  |

```sh
bash scripts/provision.sh dev restore          # .provision/ and config/instance.jsonc from Doppler
bash scripts/provision.sh dev up               # or stand up a new instance; saves to Doppler
bash scripts/sync-deploy-config.sh dev --dry-run
bash scripts/sync-deploy-config.sh dev         # Doppler syncs it to GitHub
gh workflow run deploy.yml -R forestrie/thinker -f environment=dev
```

## Development

```sh
pnpm install
cp apps/scribe-worker/.dev.vars.example apps/scribe-worker/.dev.vars   # add ANTHROPIC_API_KEY
pnpm dev            # wrangler dev (local DO + chat at http://localhost:8787)
pnpm typecheck
```

The model is Anthropic via the AI-SDK provider, selected in the Scribe's
`getModel()` — swappable by design. Default `claude-sonnet-5`; set
`MODEL_ID=claude-opus-4-8` for max quality.

## Auth & per-user instances (M1)

Every agent route requires a wcc-1 session (ARC-0023, minimal self-contained
implementation in `apps/scribe-worker/src/auth.ts`):

1. `POST /auth/challenge` → `{ challenge, message }`
2. Wallet `personal_sign`s `message` (EIP-191/KS256)
3. `POST /auth/session` `{ challenge, signature }` → `{ token, sub }` where
   `sub` is the recovered wallet address (TTL 10 min)
4. Talk to **your own** instance only: `/agents/scribe/user-<sub>/…` with
   `Authorization: Bearer <token>` (HTTP) or `?token=<token>` (WebSocket
   connect). Any other instance name → 403; the DO also binds its owner on
   first touch.

`GET /agents/scribe/user-<sub>/identity` returns the agent's per-instance
ES256 signing key (`kid` = x coordinate — the future `grantData` binding).
The private key is generated in the DO and stored only wrapped under
`SCRIBE_KEK` (workerd cannot persist CryptoKeys — spike S1), unwrapped to a
non-extractable handle at load. With `DEV_AUTH=1`, `Bearer dev:<name>` skips
the wallet flow locally. Smoke test: `node test/m1-smoke.mjs` against
`pnpm dev`.

## Receipts & the tamper beat (M4)

After a turn's work statement registers, the Scribe's own **scheduled task**
follows sequencing and collects the sealed receipt (T7→T8) — nothing in the
chat path ever waits on the lane. `GET …/receipts` exports every work unit
with its verify artifacts plus the DO's _currently claimed_ transcript for
each turn, and `scripts/verify-receipts.sh` verifies it all **offline** (the
log absent, trust root = the agent's public key):

```sh
scripts/verify-receipts.sh --url http://localhost:8787/agents/scribe/user-<sub> \
                           --token <bearer>          # or --export receipts.json
```

Checks per work unit: the user's KS256 envelope signature, the agent's ES256
statement signature, the receipt (inclusion proof + sealed checkpoint +
delegation cert via `@forestrie/receipt-verify`), `workId = H(envelope)`
binding, **input-binding** when the export is a proof bundle (see below), and
**transcript-binding** — the DO's claimed output hashes to what the receipt
committed. That last one is the demo beat:

```sh
# 1. chat, wait for state=receipted, verify → all pass
# 2. stop wrangler dev, rewrite the DO's memory of what the agent said:
scripts/tamper.sh --leaf <leafId> "what it said" "what you wish it said"
# 3. restart wrangler dev, re-verify:
scripts/verify-receipts.sh …   # ✘ transcript-binding — the record was tampered
```

Smoke test: `node test/m4-smoke.mjs` against `pnpm dev` (runs a real attested
turn, waits for DO-driven collection, verifies, and proves divergence on a
tampered export).

## Privacy: commit the hash, not the prompt

The log holds **commitments, not words**. The wallet signs
`inputHash = H(nonce ‖ input)` — the plaintext goes to the worker, because the
model must read it, and stops there. The work statement no longer embeds the
envelope (`workId ≡ SHA-256(envelope)` already binds it), and `outputHash` is
salted by the statement's own salt. Nothing on the outbound path carries text.

Two consequences the code enforces:

- **Admission re-derives the commitment.** `verifyAttestedInput` refuses the
  turn unless `H(nonce ‖ input)` equals the signed `inputHash`. Skip that and
  the signature stops binding what the agent ran while every tick stays green —
  it is the load-bearing line of the whole scheme.
- **The user keeps the opening.** The browser stores
  `{workId, input, envelopeB64}` in localStorage and can export a **proof
  bundle** — the `/receipts` export plus those openings — which
  `scripts/verify-receipts.sh --export <bundle>` verifies offline, forever,
  with the service switched off. "Delete my messages" clears the local copies
  only; log entries are permanent by design.

Per-user retention is bounded and expiring (1000 records, 4 KB per input, one
week). The sweep runs daily from the `DemoBudget` DO — which holds no text —
and deletes work records, Think transcript rows, the FTS mirror, compaction
summaries and durable submissions past the window. An interval schedule on
`Scribe` itself would wake every idle user's instance forever.

## Milestones

- **M0** (this scaffold): workspace + bare Scribe Think DO streaming chat.
- **M1** (done): per-user routing (Option B), wcc-1 edge auth, DO-resident
  agent key (C2) behind the `KeyProvider` custody seam.
- **M2** (done): Forestrie write path — COSE Sign1 statements registered under a grant.
- **M3** (done): Tier-2 attestation — user-signed input envelope embedded in the
  agent's per-turn work statement.
- **M4** (done): scheduled receipt collection + offline verification; the tamper beat.
- **M5** (done): KMS-seed key custody (C3) — the agent kid derives from
  `custodianMAC(seed, userSub, epoch)` so it is knowable **offline before the
  DO exists** (`scripts/derive-agent-kid.mjs`), which lets the grant authority
  (`scripts/authority.sh` → `grant-authority.mjs`) **pre-issue** `grant_agent`
  on it (O5). The DO collects its credentials via `GrantProvider.request` (no
  hand-configuration), and `ATTESTATION_MODE=separate` flips O4: each turn
  registers **two leaves** — the user's signed envelope under `grant_user`
  (grantData = the wallet address, KS256) on a user-owned log whose sealing
  the **wallet itself** authorizes client-side, then the agent's work
  statement. Offline verification walks the user leaf's KS256 delegation
  chain end-to-end. Smoke: `node test/m5-smoke.mjs`.
- **MU** (done): `apps/scribe-ui` — the demo's face. SvelteKit 2 / Svelte 5 on
  `adapter-cloudflare`, Cloudflare's design system via **Kumo design tokens on
  Tailwind v4** (`@cloudflare/kumo/styles/tailwind`; Kumo's React components
  don't port — components are rebuilt in Svelte, mandate-aligned). The
  framework-agnostic `agents/client` `AgentClient` is wrapped in Svelte runes
  (`src/lib/chat.svelte.ts`): transcript sync, live stream-chunk accumulation,
  the resume handshake — but turns are **never** sent as WS chat requests;
  each is a wallet-signed KS256 envelope admitted via `POST /turn`. The
  browser wallet (localStorage key) runs the whole client choreography:
  wcc-1 session, envelope signing, and the **user-log sealing delegation**
  (`delegateSealingKs256`, in the browser — the agent never holds the key).
  The **Forestrie proof panel** consumes `GET /receipts` and verifies fully
  offline in the browser with the same `think-scribe/forestrie/receipt`
  primitives — statement signature, receipt, work binding, the user leaf's
  KS256 chain, and transcript binding (the tamper beat renders as a
  "tampered" callout when the DO's memory diverges from the receipted
  commitment).

  ```sh
  pnpm dev        # the worker, :8787
  pnpm dev:ui     # vite dev, :5173 — proxies /auth + /agents (incl. WS) to :8787
  ```

  Dev lifts `DELEGATION_COORDINATOR_URL` / `KNOWN_SEALER_KEY` from the
  worker's `.dev.vars` (coordinator proxied at `/coordinator`); deployed, set
  `PUBLIC_SCRIBE_BASE`, `PUBLIC_DELEGATION_COORDINATOR_URL`,
  `PUBLIC_KNOWN_SEALER_KEY`. Smoke (against both dev servers, from
  `apps/scribe-ui`): `node --experimental-strip-types test/mu-smoke.mjs` —
  drives the exact client choreography headlessly: proxy, session, WS
  transcript sync, offline verification of receipted works, a live streamed
  turn.
