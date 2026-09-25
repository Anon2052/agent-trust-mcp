# Deploying agent-trust-mcp

> **Do not deploy without Scott's explicit approval.** Every $7/mo service needs his sign-off and gets logged on the kanban + expense ledger.

The service is a single stateless container: FastAPI REST + FastMCP (streamable HTTP at `/mcp`) + `/health`. Any host that runs a Dockerfile works.

## Recommendation: Render

**One-liner:** $7/mo flat for an always-on 512 MB container with Dockerfile support, free custom domain + automatic TLS, and GitHub auto-deploys — the cheapest predictable option for this workload. Plus ~$0.25/mo for the 1 GB billing disk → **$7.25/mo total**.

## Environment variables

| Var | Default | Notes |
|---|---|---|
| `PORT` | `8000` | Injected automatically by the host — do not set manually |
| `HOST` | `0.0.0.0` | |
| `X402_ENABLED` | `false` | **Leave off** until ready to take mainnet payments |
| `RATE_LIMIT` | `60/minute` | e.g. `600/hour` |
| `X402_PRICE_USDC` / `X402_PAY_TO` | `0.015` / unset | Per-tool overrides: `X402_PRICE_ISSUE_AGENT_CREDENTIAL_USDC` ($0.05), `X402_PRICE_CAPTURE_CONSENT_USDC` ($0.02), `X402_PRICE_GET_CONSENT_RECORD_USDC` ($0.01); verify + spending are free ($0) |
| `BILLING_DB_PATH` | `/var/lib/agent-trust-mcp/billing.db` | SQLite file for Stripe subscriber keys. Prod default is the persistent-disk mount; override per env |
| `SUBSCRIBER_MONTHLY_CREDIT_LIMIT` | `1000` | Fair-use credit cap per Pro subscriber per calendar month (UTC). Business call — Scott's to tune |
| `TRUST_DB_PATH` | `/var/lib/agent-trust-mcp/trust.db` | Consent-trail SQLite DB (persistent disk in prod) |
| `TRUST_SIGNING_KEY` | unset | **Set in production** — 64 hex chars, Ed25519 seed (`sync: false` → Render prompts at deploy) |
| `ADMIN_KEY` | unset | **Required** for `GET /billing/stats` |

No secrets are hardcoded in the image. `TRUST_SIGNING_KEY` is supplied at deploy time.

## Subscriber DB: persistent disk (Render)

The Stripe subscriber DB lives on a 1 GB Render persistent disk mounted at
`/var/lib/agent-trust-mcp`, declared in `render.yaml` via the `disk:` stanza. The same disk holds the consent-trail DB (`trust.db`).
Disks are billable (~$0.25/GB/mo), so **verify, don't assume**: after the deploy,
go to Dashboard → **agent-trust-mcp** → **Disk** page and confirm the disk exists.

## Deploy steps (only with Scott's approval)

### Render (recommended)
1. Sign in at render.com → **New → Blueprint**.
2. Connect the `Anon2052/agent-trust-mcp` repo (private — authorize the Render GitHub App).
3. Blueprint name: `agent-trust-mcp`. Review shows one web service (Starter).
4. **Deploy Blueprint** — when prompted, paste your `TRUST_SIGNING_KEY` (generate: `python -c "import secrets; print(secrets.token_hex(32))"`).
5. **Create Web Service** — deploys on every push to `main`.
6. Custom domain: **Settings → Custom Domains** (free, TLS automatic).

## Local verification

```bash
docker build -t agent-trust-mcp:prod .
docker run --rm -p 8000:8000 agent-trust-mcp:prod
curl localhost:8000/health   # -> {"status":"ok", ...}
```
