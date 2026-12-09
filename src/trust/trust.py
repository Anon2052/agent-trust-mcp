"""Agent identity credentials + per-transaction consent trail.

"Know Your Agent" for agentic commerce: the operator issues Ed25519-signed
agent credentials (identity, spending cap, permission scopes). Merchants
verify credentials for free; every purchase captures a signed consent record
— the machine-readable authorization trail used for chargeback defense and
false-decline prevention (FTC Jan 2026: merchants keep liability for
unauthenticated agent purchases).

Positioning: a neutral cross-network utility, not "the" standard. It
complements Amex/Visa/Stripe's own kits by giving any merchant, on any
rail, a verifiable consent record.

Signing key: ``TRUST_SIGNING_KEY`` env var, 64 hex chars (a 32-byte Ed25519
seed). Unset -> an ephemeral key is generated at startup (credentials will
NOT survive a restart; a warning is logged). The public key is published at
``/.well-known/trust-pubkey.json`` so anyone can verify credentials offline.
"""

from __future__ import annotations

import base64
import binascii
import calendar
import json
import logging
import os
import secrets
import sqlite3
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ed25519

from .errors import hinted

log = logging.getLogger("trust.trust")

ISSUER = "agent-trust-mcp"
DEFAULT_TTL_DAYS = 30
MAX_TTL_DAYS = 365

# Production default: a Render persistent-disk mount declared in render.yaml
# (``disk:`` stanza, mountPath ``/var/lib/agent-trust-mcp``). ``TRUST_DB_PATH``
# overrides it (tests, local dev). Never ``./data`` in production: Render's
# filesystem is ephemeral, so a relative path would wipe the consent trail
# on redeploy.
DEFAULT_DB_PATH = "/var/lib/agent-trust-mcp/trust.db"

_CONSENT_SCHEMA = """CREATE TABLE IF NOT EXISTS consent_records (
    consent_id TEXT PRIMARY KEY,
    credential_id TEXT NOT NULL,
    agent_name TEXT NOT NULL,
    owner TEXT NOT NULL,
    merchant TEXT NOT NULL,
    amount_usd REAL NOT NULL,
    description TEXT NOT NULL,
    scope TEXT,
    captured_at TEXT NOT NULL,
    record_json TEXT NOT NULL,
    signature TEXT NOT NULL
)"""


class TrustError(Exception):
    """Domain error: bad input, invalid/expired credential, cap exceeded."""


# --------------------------------------------------------------------------
# Key management


_signing_key: ed25519.Ed25519PrivateKey | None = None
_ephemeral_warned = False


def _load_signing_key() -> ed25519.Ed25519PrivateKey:
    """Operator Ed25519 signing key.

    ``TRUST_SIGNING_KEY``: 64 hex chars = 32-byte seed. Unset -> generate an
    ephemeral key (startup warning; credentials don't survive restarts).
    Fail closed on malformed configured keys: raise, don't fall back.
    """
    global _signing_key, _ephemeral_warned
    if _signing_key is not None:
        return _signing_key
    raw = os.environ.get("TRUST_SIGNING_KEY", "").strip()
    if raw:
        try:
            seed = bytes.fromhex(raw)
        except ValueError as exc:
            raise TrustError("TRUST_SIGNING_KEY must be 64 hex chars (32-byte seed)") from exc
        if len(seed) != 32:
            raise TrustError("TRUST_SIGNING_KEY must be 64 hex chars (32-byte seed)")
        _signing_key = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
        log.info("trust signing key loaded from TRUST_SIGNING_KEY")
    else:
        _signing_key = ed25519.Ed25519PrivateKey.generate()
        if not _ephemeral_warned:
            log.warning(
                "TRUST_SIGNING_KEY not set — using an EPHEMERAL signing key. "
                "Issued credentials will NOT verify after a restart. "
                "Set TRUST_SIGNING_KEY (64 hex chars) in production."
            )
            _ephemeral_warned = True
    return _signing_key


def reset_signing_key() -> None:  # for tests
    """Drop the cached key so tests can pin TRUST_SIGNING_KEY per case."""
    global _signing_key, _ephemeral_warned
    _signing_key = None
    _ephemeral_warned = False


def public_key_dict() -> dict:
    """Public verification key, published at /.well-known/trust-pubkey.json."""
    pub = _load_signing_key().public_key()
    raw = pub.public_bytes_raw()
    return {
        "issuer": ISSUER,
        "alg": "Ed25519",
        "public_key_base64": base64.b64encode(raw).decode("ascii"),
    }


# --------------------------------------------------------------------------
# Canonical signing


def _canonical(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sign_b64(payload: bytes) -> str:
    return base64.b64encode(_load_signing_key().sign(payload)).decode("ascii")


def _verify_b64(payload: bytes, signature_b64: str) -> bool:
    try:
        sig = base64.b64decode(signature_b64, validate=True)
    except (binascii.Error, ValueError):
        return False
    try:
        _load_signing_key().public_key().verify(sig, payload)
    except Exception:  # noqa: BLE001 - any crypto failure means invalid
        return False
    return True


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _now_epoch() -> int:
    return int(time.time())


# --------------------------------------------------------------------------
# Credential issuance + verification


def _validate_issue_args(
    agent_name: str, owner: str, spending_cap_usd: float, scopes: list, ttl_days: int
) -> None:
    if not isinstance(agent_name, str) or not 1 <= len(agent_name) <= 100:
        raise TrustError(
            hinted(
                "agent_name must be a string of 1-100 chars",
                "pass a short human-readable agent name, e.g. 'shopper-1'",
            )
        )
    if not isinstance(owner, str) or not 1 <= len(owner) <= 200:
        raise TrustError(
            hinted(
                "owner must be a string of 1-200 chars",
                "pass the accountable human or organization, e.g. 'Acme Inc'",
            )
        )
    try:
        cap = float(spending_cap_usd)
    except (TypeError, ValueError) as exc:
        raise TrustError(
            hinted(
                "spending_cap_usd must be a positive number",
                "pass a JSON number, e.g. 500 or 500.00 (no currency symbols)",
            )
        ) from exc
    if not 0 < cap <= 1_000_000:
        raise TrustError(
            hinted(
                "spending_cap_usd must be > 0 and <= 1000000",
                "choose a cap between 0.01 and 1000000 USD",
            )
        )
    if not isinstance(scopes, list) or not 1 <= len(scopes) <= 50:
        raise TrustError(
            hinted(
                "scopes must be a non-empty list (max 50)",
                'pass a list of permission scope strings, e.g. ["shopping", "travel"]',
            )
        )
    for scope in scopes:
        if not isinstance(scope, str) or not 1 <= len(scope) <= 64:
            raise TrustError(
                hinted(
                    "each scope must be a string of 1-64 chars",
                    "use short scope names, e.g. 'shopping' or 'travel'",
                )
            )
    if not isinstance(ttl_days, int) or isinstance(ttl_days, bool):
        raise TrustError(
            hinted(
                "ttl_days must be an integer",
                "pass whole days as a JSON integer, e.g. 30",
            )
        )
    if not 1 <= ttl_days <= MAX_TTL_DAYS:
        raise TrustError(
            hinted(
                f"ttl_days must be 1-{MAX_TTL_DAYS}",
                "choose a credential lifetime between 1 and 365 days (default 30)",
            )
        )


def issue_agent_credential(
    agent_name: str,
    owner: str,
    spending_cap_usd: float,
    scopes: list,
    ttl_days: int = DEFAULT_TTL_DAYS,
) -> dict:
    """Issue a signed agent credential.

    Returns the credential dict: claims + ``signature`` (base64 Ed25519 over
    the canonical claims JSON). The credential is self-contained — a merchant
    verifies it with the published public key, no callback needed.
    """
    _validate_issue_args(agent_name, owner, spending_cap_usd, scopes, ttl_days)
    now = _now_epoch()
    claims = {
        "credential_id": "cred_" + secrets.token_hex(12),
        "agent_name": agent_name,
        "owner": owner,
        "spending_cap_usd": round(float(spending_cap_usd), 2),
        "scopes": list(scopes),
        "issued_at": _now_iso(),
        "expires_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now + ttl_days * 86400)),
        "issuer": ISSUER,
    }
    credential = dict(claims)
    credential["signature"] = _sign_b64(_canonical(claims))
    log.info(
        "issued credential %s for agent %r (owner %r, cap $%s)",
        claims["credential_id"],
        agent_name,
        owner,
        claims["spending_cap_usd"],
    )
    return credential


def verify_agent_credential(credential: dict) -> dict:
    """Verify a credential's signature and expiry.

    Free to call (merchants must verify cheaply — that's the adoption lever).
    Returns ``{"valid": True, "claims": {...}}`` or
    ``{"valid": False, "error": "..."}``. Never raises on bad input.
    """
    if not isinstance(credential, dict):
        return {
            "valid": False,
            "error": "credential must be an object",
            "hint": "pass the credential object exactly as returned by "
            "issue_agent_credential (a JSON object with claims plus signature)",
        }
    signature = credential.get("signature")
    claims = {k: v for k, v in credential.items() if k != "signature"}
    required = (
        "credential_id",
        "agent_name",
        "owner",
        "spending_cap_usd",
        "scopes",
        "issued_at",
        "expires_at",
        "issuer",
    )
    missing = [k for k in required if k not in claims]
    if missing:
        return {
            "valid": False,
            "error": f"missing claims: {', '.join(missing)}",
            "hint": "the credential is incomplete; pass the full object "
            "returned by issue_agent_credential without removing fields",
        }
    if claims.get("issuer") != ISSUER:
        return {
            "valid": False,
            "error": f"unknown issuer {claims.get('issuer')!r}",
            "hint": "only credentials issued by this service verify here; "
            "issue one with issue_agent_credential",
        }
    if not isinstance(signature, str) or not signature:
        return {
            "valid": False,
            "error": "missing signature",
            "hint": "include the signature field exactly as issued; unsigned claims cannot verify",
        }
    if not _verify_b64(_canonical(claims), signature):
        return {
            "valid": False,
            "error": "invalid signature",
            "hint": "the claims do not match the signature; pass the "
            "credential unmodified, or issue a fresh credential",
        }
    try:
        exp = time.strptime(str(claims["expires_at"]), "%Y-%m-%dT%H:%M:%SZ")
        # expires_at is UTC ("...Z"): calendar.timegm interprets the struct
        # as UTC. time.mktime would read it as local time — identical on
        # Render's UTC containers, wrong anywhere else (v2.7.0 checklist).
        expired = calendar.timegm(exp) < _now_epoch() - 5  # 5s clock-skew grace
    except (ValueError, TypeError):
        return {
            "valid": False,
            "error": "unparseable expires_at",
            "hint": "expires_at must be the ISO-8601 UTC timestamp as "
            "issued; pass the credential unmodified",
        }
    if expired:
        return {
            "valid": False,
            "error": "credential expired",
            "hint": "issue a fresh credential with issue_agent_credential "
            "and retry with the new credential",
        }
    return {"valid": True, "claims": claims}


# --------------------------------------------------------------------------
# Consent trail (SQLite)


def db_path() -> Path:
    return Path(os.environ.get("TRUST_DB_PATH", DEFAULT_DB_PATH))


def init_db() -> Path:
    """Create the consent-trail DB (and parent dir) if missing. Idempotent."""
    path = db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(path) as conn:
        conn.execute(_CONSENT_SCHEMA)
        conn.commit()
    return path


def _spent_for_credential(credential_id: str) -> tuple[float, int]:
    init_db()
    with sqlite3.connect(db_path()) as conn:
        row = conn.execute(
            "SELECT COALESCE(SUM(amount_usd), 0), COUNT(*) FROM consent_records "
            "WHERE credential_id = ?",
            (credential_id,),
        ).fetchone()
    return round(float(row[0] or 0.0), 2), int(row[1])


def capture_consent(
    credential: dict,
    merchant: str,
    amount_usd: float,
    description: str,
    scope: str | None = None,
) -> dict:
    """Capture a signed per-transaction consent record.

    Validates the credential (signature + expiry), checks the requested
    ``scope`` against the credential's scopes, and enforces the spending
    cap against the existing trail. On success the record is signed by the
    service and stored — the returned ``receipt`` is the machine-readable
    authorization a merchant keeps for chargeback defense.

    Raises ``TrustError`` on any validation failure (fail closed).
    """
    verdict = verify_agent_credential(credential)
    if not verdict["valid"]:
        raise TrustError(
            hinted(
                f"invalid credential: {verdict['error']}",
                verdict.get(
                    "hint",
                    "pass the credential object exactly as returned by issue_agent_credential",
                ),
            )
        )
    claims = verdict["claims"]
    if not isinstance(merchant, str) or not 1 <= len(merchant) <= 200:
        raise TrustError(
            hinted(
                "merchant must be a string of 1-200 chars",
                "pass the merchant name, e.g. 'Example Store'",
            )
        )
    try:
        amount = round(float(amount_usd), 2)
    except (TypeError, ValueError) as exc:
        raise TrustError(
            hinted(
                "amount_usd must be a positive number",
                "pass the purchase amount as a JSON number, e.g. 49.99",
            )
        ) from exc
    if amount <= 0:
        raise TrustError(
            hinted(
                "amount_usd must be positive",
                "pass an amount greater than 0, e.g. 49.99",
            )
        )
    if not isinstance(description, str) or not 1 <= len(description) <= 500:
        raise TrustError(
            hinted(
                "description must be a string of 1-500 chars",
                "describe the purchase in one line, e.g. '2x running shoes'",
            )
        )
    if scope is not None:
        if not isinstance(scope, str) or not 1 <= len(scope) <= 64:
            raise TrustError(
                hinted(
                    "scope must be a string of 1-64 chars",
                    "omit scope, or pass one of the credential's granted scopes",
                )
            )
        if scope not in claims["scopes"]:
            raise TrustError(
                hinted(
                    f"scope {scope!r} not granted by this credential "
                    f"(granted: {', '.join(claims['scopes'])})",
                    "use one of the granted scopes, omit scope, or issue a "
                    "credential that grants this scope",
                )
            )
    spent, _count = _spent_for_credential(claims["credential_id"])
    cap = float(claims["spending_cap_usd"])
    if spent + amount > cap:
        raise TrustError(
            hinted(
                f"spending cap exceeded: ${spent:.2f} already authorized of "
                f"${cap:.2f} cap; ${amount:.2f} would exceed it",
                "lower the amount to fit the remaining cap (see "
                "agent_spending), or issue a credential with a higher cap",
            )
        )

    record = {
        "consent_id": "con_" + secrets.token_hex(12),
        "credential_id": claims["credential_id"],
        "agent_name": claims["agent_name"],
        "owner": claims["owner"],
        "merchant": merchant,
        "amount_usd": amount,
        "description": description,
        "scope": scope,
        "captured_at": _now_iso(),
        "issuer": ISSUER,
    }
    signature = _sign_b64(_canonical(record))
    init_db()
    with sqlite3.connect(db_path()) as conn:
        conn.execute(
            "INSERT INTO consent_records (consent_id, credential_id, agent_name, "
            "owner, merchant, amount_usd, description, scope, captured_at, "
            "record_json, signature) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                record["consent_id"],
                record["credential_id"],
                record["agent_name"],
                record["owner"],
                record["merchant"],
                record["amount_usd"],
                record["description"],
                record["scope"],
                record["captured_at"],
                json.dumps(record, sort_keys=True),
                signature,
            ),
        )
        conn.commit()
    log.info(
        "consent %s captured: agent %r -> merchant %r $%.2f",
        record["consent_id"],
        claims["agent_name"],
        merchant,
        amount,
    )
    receipt = dict(record)
    receipt["signature"] = signature
    return {"consent_id": record["consent_id"], "receipt": receipt}


def get_consent_record(consent_id: str) -> dict | None:
    """Fetch one consent record by ID (chargeback-defense lookup).

    Returns the stored record + service signature, or None. The receipt's
    signature verifies with the published public key.
    """
    if not isinstance(consent_id, str) or not consent_id:
        return None
    init_db()
    with sqlite3.connect(db_path()) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT record_json, signature FROM consent_records WHERE consent_id = ?",
            (consent_id,),
        ).fetchone()
    if row is None:
        return None
    record = json.loads(row["record_json"])
    record["signature"] = row["signature"]
    return record


def agent_spending(credential: dict) -> dict:
    """Spending position for a credential: cap, authorized, remaining.

    Free to call. Raises ``TrustError`` if the credential is invalid.
    """
    verdict = verify_agent_credential(credential)
    if not verdict["valid"]:
        raise TrustError(
            hinted(
                f"invalid credential: {verdict['error']}",
                verdict.get(
                    "hint",
                    "pass the credential object exactly as returned by issue_agent_credential",
                ),
            )
        )
    claims = verdict["claims"]
    spent, count = _spent_for_credential(claims["credential_id"])
    cap = round(float(claims["spending_cap_usd"]), 2)
    return {
        "credential_id": claims["credential_id"],
        "agent_name": claims["agent_name"],
        "cap_usd": cap,
        "authorized_usd": spent,
        "remaining_usd": round(cap - spent, 2),
        "consent_count": count,
    }
