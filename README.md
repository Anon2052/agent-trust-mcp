# agent-trust-mcp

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

Credentials are self-contained signed JSON — merchants verify offline using the public key at `/.well-known/trust-pubkey.json`.

## Endpoints

- `GET /health` → `{"status","version","x402","stripe"}`
- `POST /credential/issue` → issue a credential
- `POST /credential/verify` → verify (free)
- `POST /consent/capture` → capture a signed consent record
- `GET /consent/{consent_id}` → fetch a record (404 if unknown)
- `POST /agent/spending` → spending position (free)
- `GET /.well-known/trust-pubkey.json` → service public key (Ed25519, base64)
- `POST /mcp` → MCP over streamable HTTP (stateless)

60/min per-IP rate limit (`RATE_LIMIT`). x402 micropayment metering is **facilitator-verified** (real EIP-3009 USDC authorizations on Base) behind `X402_ENABLED=false` — off by default. Stripe monthly plans via `/billing/*` are off by default too (`STRIPE_ENABLED=false`).

## Payments

Two independent, off-by-default payment paths:

- **x402 per-call**: `X402_ENABLED=true` + `X402_PAY_TO` (your Base wallet) + `X402_FACILITATOR_URL`. Prices: `issue_agent_credential` $0.05, `capture_consent` $0.02, `get_consent_record` $0.01; `verify_agent_credential` and `agent_spending` are **free** (merchants must verify cheaply — free verification is the adoption lever). Overridable via `X402_PRICE_<TOOL>_USDC` (fallback `X402_PRICE_USDC=0.015`). JSON-RPC discovery methods stay free. The default facilitator (`https://x402.org/facilitator`) is **Base Sepolia testnet only** — mainnet needs `https://api.cdp.coinbase.com/platform/v2/x402` + CDP keys.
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
