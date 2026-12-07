# agent-trust-mcp

[![agent-trust-mcp MCP connector – tool definition quality and endpoint health on Glama](https://glama.ai/mcp/connectors/dev.ioconnex/agent-trust-mcp/badges/score.svg)](https://glama.ai/mcp/connectors/dev.ioconnex/agent-trust-mcp)

"Know Your Agent" for agentic commerce: signed agent identity credentials + per-transaction consent records, as an MCP server (streamable HTTP) + REST API. Connector in the monetized IOConnex LLC portfolio.

## Plain English

When an AI agent buys something on your behalf, the merchant has a problem: how do they know the agent is really acting for you, with your permission, within limits you set? Since January 2026, the FTC holds merchants liable for purchases made by unauthenticated agents — so merchants need proof, not promises.

This server is that proof layer. It does two things:

1. **Agent ID cards.** You (or your agent platform) issue a signed digital ID card for an agent: who it is, who owns it, how much it's allowed to spend, and what it's allowed to do (shopping, travel, …). The card is cryptographically signed, so any merchant can verify it instantly — no phone-home, no account needed.
2. **Signed receipts for every purchase.** Before money moves, the agent presents its ID card and the merchant captures a signed consent record: who bought what, from whom, for how much, under which permission. That record is the merchant's chargeback defense and the reason legitimate agent purchases stop getting wrongly flagged as fraud.

It's a neutral utility — it works with any payment rail (x402, Stripe, cards) and doesn't compete with Amex/Visa/Stripe's own agent kits. Think of it as the notary stamp for the agent economy.

## Tools

| Tool | What it does |
|---|---|
| `issue_agent_credential(agent_name, owner, spending_cap_usd, scopes, ttl_days=30)` | Mint a signed agent credential (Ed25519). Returns the credential: claims + signature. |
| `verify_agent_credential(credential)` | **Free.** Check a credential's signature + expiry → `{valid, claims}` or `{valid: false, error}`. |
| `capture_consent(credential, merchant, amount_usd, description, scope?)` | Authorize one purchase: checks signature, expiry, scope grant, and spending cap against the trail, then stores a service-signed consent record → `{consent_id, receipt}`. |
| `get_consent_record(consent_id)` | Fetch a stored consent record (chargeback-defense lookup). |
| `agent_spending(credential)` | **Free.** Cap vs authorized vs remaining for a credential. |
| `register_agent_addresses(credential, addresses)` | Bind an identity's Base and/or Solana addresses to its credential (chain-agnostic identity, card 46). One address binds to exactly one identity; re-binding by the same identity is idempotent. An entry may carry a challenge-sign proof `{"challenge_id", "signature"}` (see below) — verified proofs record `proof_status: "verified"`, entries without a proof bind as `"unverified"` claims. Returns service-signed bindings. |
| `request_address_challenge(credential, chain, address)` | **Free.** Issue a single-use signing challenge proving wallet ownership of an address. The registrant signs the returned `message` with the wallet key and passes `{"challenge_id", "signature"}` as the entry's proof to `register_agent_addresses`. Challenges expire after 10 minutes and cannot be reused; issuing one binds nothing by itself. |
| `revoke_agent_address(credential, chain, address)` | Revoke one of the caller's own bindings (owner-only). The binding disappears from queries and the address becomes free for re-binding, but past outcome events are kept — revocation hides an address, it does not erase reported history. Rotation = revoke + re-bind (with a fresh challenge-sign proof where supported). Returns a signed revocation receipt. |
| `report_outcome(reporter_credential, outcome, subject_credential_id \| subject_chain+subject_address, amount_usd?, reference?, note?)` | A counterparty reports a transaction outcome (`success` / `failure` / `dispute`) about another identity, identified by credential_id or by a bound chain address. Reporters are credential-authenticated; self-reports are rejected; a `(reporter, subject, reference)` triple can be reported once. Returns a signed event receipt. |
| `get_agent_reputation(credential_id \| chain+address, formula?)` | **Free.** Signed reputation attestation: score, grade, confidence, full event breakdown, bound addresses (with `proof_status`). Unknown identity → `found: false` (MCP) / 404 (REST). `formula` defaults to `rep-v1` (stable); pass `rep-v2` for reporter-weighted scoring. |
| `get_agent_reputation_history(credential_id \| chain+address, formula?)` | **Free.** Score-over-time: one point per outcome event (score immediately after that event) plus the current score, service-signed. Unknown identity → `found: false` / 404. `formula` defaults to `rep-v1`; `rep-v2` replays with current reporter weights (retrospective — see below). |

Credentials are self-contained signed JSON — merchants verify offline using the public key at `/.well-known/trust-pubkey.json`.

### Reputation scoring (formula `rep-v1`)

Deterministic and published, so any holder can recompute the score from the events it references:

```
score = round(100 × (S + 5) / (S + F + 1.5×D + 10), 1)
```

`S` = success reports, `F` = failure reports, `D` = dispute reports (weighted 1.5× — a dispute is worse than a plain failure). The +5/+10 terms are a Bayesian prior: a new identity with no reports scores 50.0, a single success can't mint a perfect record, and reputation moves only as counterparty evidence accumulates. Grades: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F < 40. Confidence: `established` (≥ 10 events), `emerging` (≥ 3), else `insufficient_data`. The response carries the full breakdown (counts, distinct reporters, reported volume) and a service signature over the payload.

### Reputation scoring, v2 (`rep-v2`, opt-in)

The default query still returns `rep-v1` scores unchanged — existing integrators see nothing different. Pass `formula="rep-v2"` (MCP arg, or `?formula=rep-v2` on REST) for reporter-weighted scoring over the same events:

```
weight = gate × quality × (1.5 if consent-linked else 1.0), capped at 1.5
  gate    = 0.25 (reporter has < 3 events) | 0.6 (3–9) | 1.0 (≥ 10)
  quality = 0.5 + 0.5 × (reporter's own rep-v1 score / 100)
score_v2 = round(100 × (S_w + 5) / (S_w + F_w + 1.5×D_w + 10), 1)
```

`S_w`/`F_w`/`D_w` are the weight-summed event counts; grades, confidence (on raw event count), and the Bayesian prior are the same shape as v1. A report is **consent-linked** when its `reference` is a consent record this service issued *for the subject* — a transaction that actually passed through the consent trail, verified in-DB. Weights derive from each reporter's `rep-v1` record only (no recursion), and are computed at query time, so a v2 score can move when a reporter's own reputation moves. Worked checks (in tests): one success from a brand-new reporter scores v2 50.9 (vs v1 54.5 — a stranger cannot mint trust); one success from an established reporter (v1 75.0) scores v2 54.0; the same reporter's consent-linked success scores 51.4 vs 50.9 unlinked. The v2 breakdown carries the weighted counts and the consent-linked event count.

**History note:** v1 history is an exact replay. v2 history applies each reporter's *current* weight to every point, so it shows "what today's weights say about the past", not a contemporaneous record — documented here rather than hidden.

**Challenge-sign, honestly:** Solana bindings can be *proven* — a Solana address is the base58 public key, so the service verifies the Ed25519 signature over the challenge message exactly (signatures accepted as base64 or base58). **EVM (Base) challenge-sign is NOT implemented:** verifying an EVM `personal_sign` needs secp256k1 public-key recovery plus Keccak-256 hashing, neither of which the stdlib or the existing `cryptography` dependency provides, and session 2 deliberately added no new dependency for it (a hand-rolled recovery would be custom crypto). Consequences, all fail-closed: an EVM binding submitted *with* a proof is rejected outright (never silently accepted as verified); EVM bindings *without* a proof remain credential-authenticated claims (`proof_status: "unverified"`), exactly as in v1. The gap is pinned by a skipped test (`test_evm_challenge_sign_verifies_when_supported`) plus passing tests proving the rejection — when a vetted secp256k1/Keccak dependency lands, that test un-skips and EVM proofs verify the same way Solana's do. Until then, treat `verified` Solana bindings as proven ownership and `unverified` bindings (all EVM, plus proof-less Solana) as claims.

## Endpoints

- `GET /health` → `{"status","version","x402","stripe"}`
- `POST /credential/issue` → issue a credential
- `POST /credential/verify` → verify (free)
- `POST /consent/capture` → capture a signed consent record
- `GET /consent/{consent_id}` → fetch a record (404 if unknown)
- `POST /agent/spending` → spending position (free)
- `POST /reputation/register` → bind Base/Solana addresses to an identity (entries may carry a challenge-sign `proof`)
- `POST /reputation/challenge` → issue a single-use address-ownership challenge (free)
- `POST /reputation/revoke` → revoke one of the caller's own bindings (past events kept)
- `POST /reputation/report` → record a counterparty outcome report
- `GET /reputation/{credential_id}` → signed reputation attestation (free; 404 if unknown; `?formula=rep-v2` for weighted scoring)
- `GET /reputation/by-address/{chain}/{address}` → same, resolved via a bound address
- `GET /reputation/{credential_id}/history` and `GET /reputation/by-address/{chain}/{address}/history` → score-over-time (free; 404 if unknown)
- `GET /.well-known/trust-pubkey.json` → service public key (Ed25519, base64)
- `POST /mcp` → MCP over streamable HTTP (stateless)

60/min per-IP rate limit (`RATE_LIMIT`). x402 micropayment metering is **facilitator-verified** (real EIP-3009 USDC authorizations on Base) behind `X402_ENABLED=false` — off by default. Stripe monthly plans via `/billing/*` are off by default too (`STRIPE_ENABLED=false`).

## Payments

Two independent, off-by-default payment paths:

- **x402 per-call**: `X402_ENABLED=true` + `X402_PAY_TO` (your Base wallet) + `X402_FACILITATOR_URL`. Prices: `issue_agent_credential` $0.05, `capture_consent` $0.02, `get_consent_record` $0.01, `register_agent_addresses` $0.02, `revoke_agent_address` $0.01, `report_outcome` $0.01; `verify_agent_credential`, `agent_spending`, `get_agent_reputation`, `get_agent_reputation_history` and `request_address_challenge` are **free** (merchants must verify cheaply — free queries are the adoption lever; the challenge is a prerequisite to a paid bind, so charging for it would tax verification itself). v1 prices unchanged. Overridable via `X402_PRICE_<TOOL>_USDC` (fallback `X402_PRICE_USDC=0.015`). JSON-RPC discovery methods stay free. The default facilitator (`https://x402.org/facilitator`) is **Base Sepolia testnet only** — mainnet needs `https://api.cdp.coinbase.com/platform/v2/x402` + CDP keys.
- **Stripe monthly**: `STRIPE_ENABLED=true` + `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `STRIPE_PRICE_ID`. The Pro plan is priced **per verified agent**: each subscription covers issuing/operating credentials for a fleet of agents, with per-consent micro-fees on x402 for overage. `POST /billing/checkout` → Checkout Session; the webhook provisions a subscriber; `GET /billing/key?session_id=...` returns a one-time subscriber token. Send it as `X-Subscriber-Key` to bypass per-call charges. Only SHA-256 hashes of tokens are stored (SQLite, `BILLING_DB_PATH`).

Payments stay OFF until the business is ready to take money (LLC + bank + Stripe account in place).

## Signing key

`TRUST_SIGNING_KEY` — 64 hex chars (a 32-byte Ed25519 seed). **Set this in production**: without it the server generates an ephemeral key at startup and issued credentials stop verifying after a restart (a warning is logged). Generate one with `python -c "import secrets; print(secrets.token_hex(32))"` and store it as a Render secret env var — never commit it.

## Run locally

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt && .venv/bin/pip install -e .
TRUST_DB_PATH=/tmp/trust.db uvicorn trust.rest_app:app --host 0.0.0.0 --port 8000
curl localhost:8000/health
curl localhost:8000/.well-known/trust-pubkey.json
```

## Environment variables

| Var | Default | Notes |
|---|---|---|
| `PORT` / `HOST` | `8000` / `0.0.0.0` | `PORT` injected by the host |
| `TRUST_SIGNING_KEY` | unset (ephemeral) | **Set in production** — 64 hex chars, Ed25519 seed |
| `TRUST_DB_PATH` | `/var/lib/agent-trust-mcp/trust.db` | Consent-trail SQLite DB (persistent disk in prod) |
| `X402_ENABLED` | `false` | **Leave off** until ready to take mainnet payments |
| `RATE_LIMIT` | `60/minute` | e.g. `600/hour` |
| `X402_PRICE_USDC` / `X402_PAY_TO` | `0.015` / unset | Per-tool: `X402_PRICE_ISSUE_AGENT_CREDENTIAL_USDC` ($0.05), `X402_PRICE_CAPTURE_CONSENT_USDC` ($0.02), `X402_PRICE_GET_CONSENT_RECORD_USDC` ($0.01); verify + spending free ($0) |
| `X402_FACILITATOR_URL` | `https://x402.org/facilitator` | **Sepolia testnet only**; mainnet = CDP facilitator URL + CDP keys |
| `STRIPE_ENABLED` | `false` | Needs `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `STRIPE_PRICE_ID` |
| `SUBSCRIBER_MONTHLY_CREDIT_LIMIT` | `1000` | Pro subscriber fair-use cap (credits; 1 credit = $0.01 of x402 list price) |
| `FREE_TIER_ENABLED` | `true` | Kill switch for the anonymous monthly free bucket |
| `FREE_MONTHLY_CREDITS` | `50` | Monthly free credits per client IP (X-Forwarded-For, first entry) |
