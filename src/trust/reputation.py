"""Cross-chain agent reputation: address bindings + outcome events + scores.

Card 46 (v1). Builds on the credential primitives in ``trust.py``: an agent
identity IS an issued credential (``credential_id``). This module adds the
reputation layer on top:

1. **Address bindings** — an agent registers its on-chain addresses (Base
   and/or Solana) under its credential identity. Bindings are stored and
   service-signed, so one identity presents one reputation across chains.
2. **Outcome events** — transaction counterparties report how a transaction
   with the subject agent turned out (``success`` / ``failure`` /
   ``dispute``). The reporter must present its own valid credential;
   self-reports are rejected. Events are stored and service-signed.
3. **Reputation score** — a deterministic, published formula (``rep-v1``,
   below) over the recorded events. The query response is itself
   service-signed, so it can be presented as a portable attestation, and it
   carries the full event breakdown so any consumer can recompute the
   score and check our arithmetic.

Non-custodial by construction: the service stores public addresses and
signed records only. It never holds funds, user keys, or user credentials
(credentials are presented per call for verification, never persisted).

Auth model (deliberately the service's existing one): presenting a valid
signed credential authorizes actions for that identity — the same
bearer-capability pattern ``capture_consent`` already uses. v2 hardening
(card 46 session 2), on top of the v1 core:

- **Challenge-sign ownership proof (Solana, fully implemented).** A
  registrant requests a nonce challenge, signs the challenge message with
  the wallet key, and the service verifies the Ed25519 signature against
  the claimed address before recording the binding. Bindings carry
  ``proof_status``: ``"verified"`` (challenge-sign passed) or
  ``"unverified"`` (credential-authenticated only, the v1 path, kept for
  backward compatibility). **EVM (Base) challenge-sign is NOT implemented:**
  secp256k1 signature recovery plus Keccak hashing are outside the stdlib
  and the existing ``cryptography`` dependency, and no new dependency was
  vetted in for session 2. An EVM binding submitted WITH a proof is
  rejected fail-closed (never silently accepted as verified); EVM bindings
  without a proof remain credential-authenticated claims, exactly as in v1.
  See ``verify_evm_signature`` and the README limitation note.
- **Reporter weighting + consent-linked boost (``rep-v2``, opt-in).** The
  default query still returns ``rep-v1`` scores unchanged. ``rep-v2``
  weights each event by the reporter's own ``rep-v1`` reputation
  (confidence-gated, so a new reporter cannot dominate) and boosts events
  whose ``reference`` is a consent record this service issued for the
  subject. Weights derive from ``rep-v1`` only — no recursion.
- **Binding revocation / rotation.** The owning identity may revoke its
  own binding; revoked bindings disappear from queries and free the
  address for re-binding, but past outcome events are NOT rewritten
  (reputation history stands — revocation hides an address, it does not
  erase what counterparties reported).
- **Reputation history.** Score-over-time by replaying stored events in
  ``reported_at`` order; no schema migration was needed (events already
  carry outcome + timestamp + reporter + reference).

Storage: same SQLite DB as the consent trail (``TRUST_DB_PATH``), separate
tables, created idempotently. No new infrastructure, no new dependencies.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import re
import secrets
import sqlite3
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .errors import hinted
from .trust import (
    TrustError,
    _canonical,
    _now_iso,
    _sign_b64,
    db_path,
    verify_agent_credential,
)
from .trust import init_db as _init_consent_db

log = logging.getLogger("trust.reputation")

FORMULA_ID = "rep-v1"
FORMULA_V2_ID = "rep-v2"
FORMULAS = (FORMULA_ID, FORMULA_V2_ID)

# Challenge-sign: single-use nonce challenges, 10-minute lifetime.
CHALLENGE_TTL_SECONDS = 600

# rep-v2 weighting (see _reporter_weight): confidence gate by the
# reporter's own rep-v1 event count, quality factor from the reporter's
# rep-v1 score, consent-link multiplier, hard cap. A brand-new reporter
# (0 events, v1 score 50.0) weighs 0.25 * 0.75 = 0.1875 — one success from
# a stranger moves a fresh subject from 50.0 to only ~50.9.
V2_GATE_NEW = 0.25  # reporter events < 3
V2_GATE_EMERGING = 0.6  # reporter events 3-9
V2_GATE_ESTABLISHED = 1.0  # reporter events >= 10
V2_CONSENT_LINK_BOOST = 1.5
V2_MAX_WEIGHT = 1.5

# ---------------------------------------------------------------------------
# Score formula (rep-v1) — published, deterministic, no hidden inputs.
#
#   S = success events, F = failure events, D = dispute events
#   effective_total = S + F + 1.5 * D        (a dispute is worse than a
#                                             plain failure: the counterparty
#                                             escalated, so it weighs 1.5x)
#   score = round(100 * (S + 5) / (effective_total + 10), 1)
#
# The +5/+10 term is a Bayesian prior (a new identity starts at 50.0 with
# zero events, and early events move the score less than late ones). The
# score depends ONLY on the event counts — no time decay, no volume
# weighting in v1 — so anyone with the breakdown can recompute it exactly.
# ---------------------------------------------------------------------------

DISPUTE_WEIGHT = 1.5
PRIOR_SUCCESSES = 5.0
PRIOR_EVENTS = 10.0

OUTCOMES = ("success", "failure", "dispute")

MAX_ADDRESSES_PER_CALL = 10
MAX_EVENTS_PER_IDENTITY_SOFT_CAP = 100_000  # sanity bound, not a product limit

_EVM_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

# Chain -> address family. v1 supports the two chains IOConnex settles on;
# the family (not the chain name) drives validation + normalization.
CHAIN_FAMILIES = {
    "base": "evm",
    "solana": "solana",
}

_BINDINGS_SCHEMA = """CREATE TABLE IF NOT EXISTS rep_address_bindings (
    binding_id TEXT PRIMARY KEY,
    credential_id TEXT NOT NULL,
    agent_name TEXT NOT NULL,
    owner TEXT NOT NULL,
    chain TEXT NOT NULL,
    address TEXT NOT NULL,
    address_norm TEXT NOT NULL,
    bound_at TEXT NOT NULL,
    record_json TEXT NOT NULL,
    signature TEXT NOT NULL,
    revoked_at TEXT,
    UNIQUE (chain, address_norm),
    UNIQUE (credential_id, chain, address_norm)
)"""

_CHALLENGES_SCHEMA = """CREATE TABLE IF NOT EXISTS rep_challenges (
    challenge_id TEXT PRIMARY KEY,
    credential_id TEXT NOT NULL,
    chain TEXT NOT NULL,
    address TEXT NOT NULL,
    address_norm TEXT NOT NULL,
    message TEXT NOT NULL,
    nonce TEXT NOT NULL,
    expires_at_epoch INTEGER NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
)"""

_EVENTS_SCHEMA = """CREATE TABLE IF NOT EXISTS rep_outcome_events (
    event_id TEXT PRIMARY KEY,
    subject_credential_id TEXT NOT NULL,
    reporter_credential_id TEXT NOT NULL,
    outcome TEXT NOT NULL,
    amount_usd REAL,
    reference TEXT,
    note TEXT,
    reported_at TEXT NOT NULL,
    record_json TEXT NOT NULL,
    signature TEXT NOT NULL,
    UNIQUE (reporter_credential_id, subject_credential_id, reference)
)"""

_INDEX_SQL = (
    "CREATE INDEX IF NOT EXISTS idx_rep_bindings_cred ON rep_address_bindings (credential_id)",
    "CREATE INDEX IF NOT EXISTS idx_rep_events_subject ON rep_outcome_events "
    "(subject_credential_id)",
)


def _init_rep_db() -> None:
    _init_consent_db()  # ensures the DB file + parent dir exist
    with sqlite3.connect(db_path()) as conn:
        conn.execute(_BINDINGS_SCHEMA)
        conn.execute(_EVENTS_SCHEMA)
        conn.execute(_CHALLENGES_SCHEMA)
        # v2 migration for DBs created by v1: bindings had no revoked_at.
        cols = {row[1] for row in conn.execute("PRAGMA table_info(rep_address_bindings)")}
        if "revoked_at" not in cols:
            conn.execute("ALTER TABLE rep_address_bindings ADD COLUMN revoked_at TEXT")
        for stmt in _INDEX_SQL:
            conn.execute(stmt)
        conn.commit()


# ---------------------------------------------------------------------------
# Address validation / normalization


def _base58_decode(text: str) -> bytes:
    num = 0
    for ch in text:
        num = num * 58 + _BASE58_ALPHABET.index(ch)
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    pad = len(text) - len(text.lstrip("1"))
    return b"\x00" * pad + raw


def _base58_encode(raw: bytes) -> str:
    """Inverse of ``_base58_decode`` (used for signature inputs + tests)."""
    num = int.from_bytes(raw, "big") if raw else 0
    out = ""
    while num > 0:
        num, rem = divmod(num, 58)
        out = _BASE58_ALPHABET[rem] + out
    pad = len(raw) - len(raw.lstrip(b"\x00"))
    return "1" * pad + out


def normalize_address(chain: str, address: str) -> str:
    """Validate an address for ``chain``; return its normalized lookup form.

    EVM addresses normalize to lowercase (checksummed and lowercase forms
    are the same account). Solana addresses are case-sensitive base58 and
    are returned unchanged after a decode check (must decode to 32 bytes).
    Raises ``TrustError`` on anything malformed (fail closed).
    """
    if chain not in CHAIN_FAMILIES:
        raise TrustError(
            hinted(
                f"unsupported chain {chain!r} (supported: {', '.join(sorted(CHAIN_FAMILIES))})",
                "pass chain as 'base' or 'solana'",
            )
        )
    if not isinstance(address, str) or not address:
        raise TrustError(
            hinted(
                "address must be a non-empty string",
                "pass the wallet address for the chain, e.g. a 0x... "
                "address for base or a base58 address for solana",
            )
        )
    family = CHAIN_FAMILIES[chain]
    if family == "evm":
        if not _EVM_ADDRESS_RE.match(address):
            raise TrustError(
                hinted(
                    f"invalid EVM address for chain {chain!r}: {address!r}",
                    "pass a 0x-prefixed 40-hex-char EVM address, e.g. "
                    "0x1234567890AbcdEF1234567890aBcdef12345678",
                )
            )
        return address.lower()
    # solana
    if not 32 <= len(address) <= 44 or any(c not in _BASE58_ALPHABET for c in address):
        raise TrustError(
            hinted(
                f"invalid Solana address: {address!r}",
                "pass a base58 Solana address (32-44 chars) that decodes to 32 bytes",
            )
        )
    try:
        raw = _base58_decode(address)
    except ValueError as exc:
        raise TrustError(
            hinted(
                f"invalid Solana address: {address!r}",
                "pass a base58 Solana address (32-44 chars) that decodes to 32 bytes",
            )
        ) from exc
    if len(raw) != 32:
        raise TrustError(
            hinted(
                f"invalid Solana address (must decode to 32 bytes): {address!r}",
                "pass a base58 Solana address (32-44 chars) that decodes to 32 bytes",
            )
        )
    return address


def _validate_chain(chain: object) -> str:
    if not isinstance(chain, str) or chain not in CHAIN_FAMILIES:
        raise TrustError(
            hinted(
                f"chain must be one of: {', '.join(sorted(CHAIN_FAMILIES))}",
                "pass chain as 'base' or 'solana'",
            )
        )
    return chain


# ---------------------------------------------------------------------------
# Challenge-sign address-ownership proof (v2)
#
# Flow: request_address_challenge -> registrant signs ``message`` with the
# wallet key -> register_agent_addresses with
# ``proof={"challenge_id", "signature"}``. The message binds the nonce to
# the (credential_id, chain, address) triple, so a signature cannot be
# replayed for another identity or address. Challenges are single-use and
# expire after CHALLENGE_TTL_SECONDS. Signatures are accepted as base64
# (the common wallet/export form) or base58 (the Solana-native form).


def _challenge_message(
    credential_id: str, chain: str, address: str, nonce: str, expires_at: str
) -> str:
    return (
        "agent-trust-mcp: bind "
        f"{chain}:{address} to {credential_id}\nnonce: {nonce}\nexpires: {expires_at}"
    )


def request_address_challenge(credential: dict, chain: str, address: str) -> dict:
    """Issue a single-use signing challenge for one (chain, address) pair.

    The caller must present the identity's own valid credential. Issuing
    a challenge does NOT bind anything — the binding happens only when
    ``register_agent_addresses`` verifies the signature against this
    challenge. A challenge for an address actively bound to a DIFFERENT
    identity is rejected up front (that binding must be revoked first).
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
    credential_id = verdict["claims"]["credential_id"]
    chain = _validate_chain(chain)
    norm = normalize_address(chain, address)
    _init_rep_db()
    with sqlite3.connect(db_path()) as conn:
        conn.row_factory = sqlite3.Row
        # Opportunistic cleanup so stale challenges do not accumulate.
        conn.execute("DELETE FROM rep_challenges WHERE expires_at_epoch < ?", (int(time.time()),))
        row = conn.execute(
            "SELECT credential_id FROM rep_address_bindings "
            "WHERE chain = ? AND address_norm = ? AND revoked_at IS NULL",
            (chain, norm),
        ).fetchone()
        if row is not None and row["credential_id"] != credential_id:
            raise TrustError(
                hinted(
                    f"address {address} on {chain} is already bound to another identity",
                    "the owning identity must revoke this binding first "
                    "(revoke_agent_address), or bind a different address",
                )
            )
        nonce = secrets.token_hex(16)
        expires_epoch = int(time.time()) + CHALLENGE_TTL_SECONDS
        expires_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(expires_epoch))
        message = _challenge_message(credential_id, chain, address, nonce, expires_at)
        challenge_id = "chl_" + secrets.token_hex(12)
        conn.execute(
            "INSERT INTO rep_challenges (challenge_id, credential_id, chain, "
            "address, address_norm, message, nonce, expires_at_epoch, used, "
            "created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)",
            (
                challenge_id,
                credential_id,
                chain,
                address,
                norm,
                message,
                nonce,
                expires_epoch,
                _now_iso(),
            ),
        )
        conn.commit()
    return {
        "challenge_id": challenge_id,
        "credential_id": credential_id,
        "chain": chain,
        "address": address,
        "message": message,
        "expires_at": expires_at,
    }


def _consume_challenge(
    challenge_id: str, credential_id: str, chain: str, address_norm: str
) -> dict:
    """Validate + single-use-consume a challenge. Raises TrustError on any
    mismatch (unknown id, wrong identity/chain/address, expired, reused).
    Fail closed: a challenge that fails validation is never usable."""
    _init_rep_db()
    with sqlite3.connect(db_path()) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT * FROM rep_challenges WHERE challenge_id = ?", (challenge_id,)
        ).fetchone()
        if row is None:
            raise TrustError(
                hinted(
                    f"unknown challenge_id {challenge_id!r}",
                    "request a fresh challenge with request_address_challenge "
                    "and use its challenge_id",
                )
            )
        if row["used"]:
            raise TrustError(
                hinted(
                    "challenge has already been used",
                    "challenges are single-use; request a fresh challenge "
                    "with request_address_challenge",
                )
            )
        if int(row["expires_at_epoch"]) < int(time.time()):
            raise TrustError(
                hinted(
                    "challenge has expired",
                    "challenges expire after 10 minutes; request a fresh "
                    "challenge with request_address_challenge",
                )
            )
        if (
            row["credential_id"] != credential_id
            or row["chain"] != chain
            or row["address_norm"] != address_norm
        ):
            raise TrustError(
                hinted(
                    "challenge does not match this identity, chain, or address",
                    "use the challenge issued for this exact credential, "
                    "chain, and address, or request a new one",
                )
            )
        conn.execute("UPDATE rep_challenges SET used = 1 WHERE challenge_id = ?", (challenge_id,))
        conn.commit()
        return dict(row)


def _decode_signature(signature: str) -> bytes:
    """Accept a 64-byte signature as base64 or base58. Anything else fails."""
    if not isinstance(signature, str) or not signature:
        raise TrustError(
            hinted(
                "proof signature must be a non-empty string",
                "sign the challenge message with the wallet key and pass "
                "the 64-byte signature as base64 or base58",
            )
        )
    try:
        raw = base64.b64decode(signature, validate=True)
    except (binascii.Error, ValueError):
        raw = b""
    if len(raw) == 64:
        return raw
    try:
        raw = _base58_decode(signature)
    except (ValueError, IndexError) as exc:
        raise TrustError(
            hinted(
                "proof signature is neither valid base64 nor base58",
                "pass the 64-byte Ed25519 signature encoded as base64 or base58",
            )
        ) from exc
    if len(raw) != 64:
        raise TrustError(
            hinted(
                "proof signature must decode to 64 bytes",
                "pass the full 64-byte Ed25519 signature as base64 or base58",
            )
        )
    return raw


def verify_solana_signature(address: str, message: str, signature: str) -> bool:
    """Verify an Ed25519 signature against a Solana address.

    A Solana address IS the base58 encoding of the 32-byte Ed25519 public
    key, so verification is exact: decode the address to the public key,
    verify the signature over the challenge message bytes. Returns True
    only on a valid signature; raises TrustError otherwise (fail closed).
    """
    try:
        pub_bytes = _base58_decode(address)
    except (ValueError, IndexError) as exc:
        raise TrustError(
            hinted(
                f"invalid Solana address: {address!r}",
                "pass a base58 Solana address (32-44 chars) that decodes to 32 bytes",
            )
        ) from exc
    if len(pub_bytes) != 32:
        raise TrustError(
            hinted(
                f"invalid Solana address (must decode to 32 bytes): {address!r}",
                "pass a base58 Solana address (32-44 chars) that decodes to 32 bytes",
            )
        )
    sig = _decode_signature(signature)
    try:
        Ed25519PublicKey.from_public_bytes(pub_bytes).verify(sig, message.encode("utf-8"))
    except Exception as exc:  # noqa: BLE001 - any crypto failure means invalid
        raise TrustError(
            hinted(
                "Solana signature verification failed",
                "sign the exact challenge message with the key for this "
                "address; do not alter the message text",
            )
        ) from exc
    return True


def verify_evm_signature(address: str, message: str, signature: str) -> bool:
    """EVM challenge-sign verification — NOT IMPLEMENTED (fail closed).

    Verifying an EVM ``personal_sign`` signature requires recovering the
    signer address from (r, s, v) over a secp256k1 curve with a Keccak-256
    message hash. Neither is available here: the stdlib has no secp256k1
    and no Keccak (``hashlib.sha3_256`` is NIST SHA-3, different padding),
    and ``cryptography`` exposes secp256k1 sign/verify but not public-key
    recovery. Implementing recovery by hand would be custom crypto — the
    thing local-build-qa exists to prevent — so session 2 deliberately did
    NOT add a vetted dependency (e.g. eth-account + its transitive tree)
    for this one check. This function always raises: callers must never
    treat an EVM proof as verified, and ``register_agent_addresses`` rejects
    any EVM binding submitted with a proof. EVM bindings without a proof
    remain credential-authenticated claims (``proof_status="unverified"``).
    """
    raise TrustError(
        hinted(
            "EVM challenge-sign verification is not yet supported: an EVM "
            "binding submitted with a proof cannot be verified and is rejected",
            "bind without a proof for a credential-authenticated "
            "(unverified) binding, or use a Solana address for a "
            "verified binding",
        )
    )


def _verify_binding_proof(
    credential_id: str, chain: str, address: str, norm: str, proof: dict
) -> str:
    """Verify a binding proof; returns ``"verified"`` or raises TrustError.

    ``proof`` must be ``{"challenge_id", "signature"}``. The challenge is
    consumed (single-use) before signature verification, so a failed
    attempt cannot be retried against the same challenge — fail closed.
    Solana verifies for real; EVM always raises (see
    ``verify_evm_signature``) — an EVM proof is never silently accepted.
    """
    if not isinstance(proof, dict):
        raise TrustError(
            hinted(
                "proof must be an object {challenge_id, signature}",
                'pass proof as {"challenge_id": "...", "signature": "..."} '
                "from request_address_challenge",
            )
        )
    challenge_id = proof.get("challenge_id")
    signature = proof.get("signature")
    if not isinstance(challenge_id, str) or not challenge_id:
        raise TrustError(
            hinted(
                "proof.challenge_id must be a non-empty string",
                "use the challenge_id returned by request_address_challenge",
            )
        )
    if not isinstance(signature, str) or not signature:
        raise TrustError(
            hinted(
                "proof.signature must be a non-empty string",
                "sign the challenge message and pass the 64-byte signature as base64 or base58",
            )
        )
    challenge = _consume_challenge(challenge_id, credential_id, chain, norm)
    family = CHAIN_FAMILIES[chain]
    if family == "solana":
        verify_solana_signature(address, challenge["message"], signature)
    else:
        verify_evm_signature(address, challenge["message"], signature)
    return "verified"


# ---------------------------------------------------------------------------
# Identity registration (address bindings)


def register_agent_addresses(credential: dict, addresses: list) -> dict:
    """Bind on-chain addresses to the identity behind ``credential``.

    ``addresses``: list of ``{"chain": ..., "address": ...}`` (1-10 per
    call; an agent may bind Base and/or Solana addresses, several per
    chain). Each entry may carry an optional ``proof`` object
    ``{"challenge_id", "signature"}`` from ``request_address_challenge``:
    a verified proof records the binding with
    ``proof_status="verified"``; an entry without a proof keeps the v1
    credential-authenticated path with ``proof_status="unverified"``.
    The caller must present the identity's own valid credential — the
    same bearer-capability pattern as the rest of the service.

    Idempotent for an address already bound to this identity (returns the
    existing binding; a verified proof upgrades an unverified binding in
    place). An address actively bound to a DIFFERENT identity is
    rejected: one address carries exactly one identity's reputation. A
    revoked binding frees the address for re-binding (see
    ``revoke_address_binding``).

    Returns ``{"credential_id", "agent_name", "bindings": [...]}`` where
    each binding is the stored record + service signature.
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
    credential_id = claims["credential_id"]

    if not isinstance(addresses, list) or not 1 <= len(addresses) <= MAX_ADDRESSES_PER_CALL:
        raise TrustError(
            hinted(
                f"addresses must be a list of 1-{MAX_ADDRESSES_PER_CALL} entries",
                'pass 1-10 entries of {"chain": "base"|"solana", "address": "..."}',
            )
        )
    wanted: list[tuple[str, str, str, dict | None]] = []
    for entry in addresses:
        if not isinstance(entry, dict):
            raise TrustError(
                hinted(
                    "each address entry must be an object {chain, address}",
                    'pass entries like {"chain": "solana", "address": "..."}',
                )
            )
        chain = _validate_chain(entry.get("chain"))
        address = entry.get("address")
        norm = normalize_address(chain, address)
        proof = entry.get("proof")
        if proof is not None and not isinstance(proof, dict):
            raise TrustError(
                hinted(
                    "proof must be an object {challenge_id, signature}",
                    'pass proof as {"challenge_id": "...", "signature": "..."} '
                    "from request_address_challenge",
                )
            )
        wanted.append((chain, address, norm, proof))

    _init_rep_db()
    # Proof verification FIRST, before any binding write transaction opens:
    # _consume_challenge writes (marks the challenge used) on its own
    # connection, which SQLite would block with "database is locked" if
    # this call already held a pending binding write. The pre-pass also
    # rejects other-identity conflicts before spending a challenge. A
    # proof for an already-verified binding is not re-spent (the binding
    # is already proven; the challenge stays usable for another bind).
    proof_statuses: list[str] = []
    for chain, address, norm, proof in wanted:
        status = "unverified"
        if proof is not None:
            with sqlite3.connect(db_path()) as read_conn:
                read_conn.row_factory = sqlite3.Row
                existing = read_conn.execute(
                    "SELECT credential_id, record_json, revoked_at "
                    "FROM rep_address_bindings WHERE chain = ? AND address_norm = ?",
                    (chain, norm),
                ).fetchone()
            if (
                existing is not None
                and existing["revoked_at"] is None
                and existing["credential_id"] != credential_id
            ):
                raise TrustError(
                    hinted(
                        f"address {address} on {chain} is already bound to another identity",
                        "the owning identity must revoke this binding first "
                        "(revoke_agent_address), or bind a different address",
                    )
                )
            already_verified = (
                existing is not None
                and existing["revoked_at"] is None
                and existing["credential_id"] == credential_id
                and json.loads(existing["record_json"]).get("proof_status") == "verified"
            )
            if already_verified:
                status = "verified"
            else:
                status = _verify_binding_proof(credential_id, chain, address, norm, proof)
        proof_statuses.append(status)

    bindings: list[dict] = []
    with sqlite3.connect(db_path()) as conn:
        conn.row_factory = sqlite3.Row
        for (chain, address, norm, _proof), proof_status in zip(
            wanted, proof_statuses, strict=True
        ):
            row = conn.execute(
                "SELECT binding_id, credential_id, record_json, signature, revoked_at "
                "FROM rep_address_bindings WHERE chain = ? AND address_norm = ?",
                (chain, norm),
            ).fetchone()
            if row is not None and row["revoked_at"] is not None:
                # Revoked bindings free the address: drop the stale row so
                # the UNIQUE(chain, address_norm) constraint admits the new
                # binding. Past outcome events are untouched (see revoke).
                conn.execute(
                    "DELETE FROM rep_address_bindings WHERE binding_id = ?",
                    (row["binding_id"],),
                )
                row = None
            if row is not None:
                if row["credential_id"] != credential_id:
                    raise TrustError(
                        hinted(
                            f"address {address} on {chain} is already bound to another identity",
                            "the owning identity must revoke this binding first "
                            "(revoke_agent_address), or bind a different address",
                        )
                    )
                record = json.loads(row["record_json"])
                record.setdefault("proof_status", "unverified")
                if proof_status == "verified" and record["proof_status"] != "verified":
                    record["proof_status"] = "verified"
                    new_sig = _sign_b64(_canonical(record))
                    conn.execute(
                        "UPDATE rep_address_bindings SET record_json = ?, signature = ? "
                        "WHERE binding_id = ?",
                        (json.dumps(record, sort_keys=True), new_sig, row["binding_id"]),
                    )
                    record["signature"] = new_sig
                else:
                    record["signature"] = row["signature"]
                bindings.append(record)
                continue
            record = {
                "binding_id": "bind_" + secrets.token_hex(12),
                "credential_id": credential_id,
                "agent_name": claims["agent_name"],
                "owner": claims["owner"],
                "chain": chain,
                "address": address,
                "proof_status": proof_status,
                "bound_at": _now_iso(),
                "issuer": "agent-trust-mcp",
            }
            signature = _sign_b64(_canonical(record))
            conn.execute(
                "INSERT INTO rep_address_bindings (binding_id, credential_id, "
                "agent_name, owner, chain, address, address_norm, bound_at, "
                "record_json, signature) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    record["binding_id"],
                    credential_id,
                    claims["agent_name"],
                    claims["owner"],
                    chain,
                    address,
                    norm,
                    record["bound_at"],
                    json.dumps(record, sort_keys=True),
                    signature,
                ),
            )
            stored = dict(record)
            stored["signature"] = signature
            bindings.append(stored)
        conn.commit()
    log.info(
        "identity %s bound %d address(es): %s",
        credential_id,
        len(bindings),
        ", ".join(f"{b['chain']}:{b['address']}" for b in bindings),
    )
    return {
        "credential_id": credential_id,
        "agent_name": claims["agent_name"],
        "bindings": bindings,
    }


def _bindings_for(credential_id: str) -> list[dict]:
    """Current (non-revoked) bindings for an identity, oldest first."""
    _init_rep_db()
    with sqlite3.connect(db_path()) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT record_json, signature FROM rep_address_bindings "
            "WHERE credential_id = ? AND revoked_at IS NULL ORDER BY bound_at, binding_id",
            (credential_id,),
        ).fetchall()
    out = []
    for row in rows:
        record = json.loads(row["record_json"])
        record.setdefault("proof_status", "unverified")  # v1 rows predate the field
        record["signature"] = row["signature"]
        out.append(record)
    return out


def resolve_address(chain: str, address: str) -> str | None:
    """Which identity (credential_id) is ``address`` on ``chain`` actively
    bound to? Revoked bindings do not resolve (the address is free)."""
    chain = _validate_chain(chain)
    norm = normalize_address(chain, address)
    _init_rep_db()
    with sqlite3.connect(db_path()) as conn:
        row = conn.execute(
            "SELECT credential_id FROM rep_address_bindings "
            "WHERE chain = ? AND address_norm = ? AND revoked_at IS NULL",
            (chain, norm),
        ).fetchone()
    return row[0] if row else None


def revoke_address_binding(credential: dict, chain: str, address: str) -> dict:
    """Revoke one of the caller's own address bindings.

    Only the owning identity may revoke its binding (credential
    authentication, same bearer pattern as registration). Revocation hides
    the binding from queries and frees the address for re-binding, but
    deliberately does NOT touch outcome events: counterparties reported
    what happened, and rewriting that history because an address rotated
    would let an agent erase a bad record by rotating. Rotation is
    revoke + re-bind (with a fresh challenge-sign proof where supported).

    Returns ``{"revoked": True, ..., "receipt"}`` — the receipt is a
    service-signed revocation record.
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
    credential_id = verdict["claims"]["credential_id"]
    chain = _validate_chain(chain)
    norm = normalize_address(chain, address)
    _init_rep_db()
    with sqlite3.connect(db_path()) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT binding_id, credential_id FROM rep_address_bindings "
            "WHERE chain = ? AND address_norm = ? AND revoked_at IS NULL",
            (chain, norm),
        ).fetchone()
        if row is None:
            raise TrustError(
                hinted(
                    f"no active binding for {address} on {chain}",
                    "check the chain and address spelling, or bind the "
                    "address first with register_agent_addresses",
                )
            )
        if row["credential_id"] != credential_id:
            raise TrustError(
                hinted(
                    "binding belongs to another identity and cannot be revoked",
                    "only the owning identity can revoke; present that identity's credential",
                )
            )
        revoked_at = _now_iso()
        conn.execute(
            "UPDATE rep_address_bindings SET revoked_at = ? WHERE binding_id = ?",
            (revoked_at, row["binding_id"]),
        )
        conn.commit()
    record = {
        "binding_id": row["binding_id"],
        "credential_id": credential_id,
        "chain": chain,
        "address": address,
        "revoked_at": revoked_at,
        "issuer": "agent-trust-mcp",
    }
    receipt = dict(record)
    receipt["signature"] = _sign_b64(_canonical(record))
    log.info(
        "identity %s revoked binding %s (%s:%s)",
        credential_id,
        row["binding_id"],
        chain,
        address,
    )
    return {"revoked": True, "receipt": receipt}


# ---------------------------------------------------------------------------
# Outcome events


def report_outcome(
    reporter_credential: dict,
    outcome: str,
    subject_credential_id: str | None = None,
    subject_chain: str | None = None,
    subject_address: str | None = None,
    amount_usd: float | None = None,
    reference: str | None = None,
    note: str | None = None,
) -> dict:
    """Record a transaction-outcome event about a subject identity.

    The reporter must present its own valid credential (the event is
    attributed to the reporter's identity; anonymous drive-by reports are
    not accepted). The subject is identified either by ``credential_id``
    or by a bound ``(subject_chain, subject_address)`` pair — exactly one
    form. Self-reports are rejected: reputation comes from counterparties.

    ``outcome``: "success" | "failure" | "dispute". ``amount_usd``,
    ``reference`` (e.g. a consent_id or tx hash) and ``note`` are optional;
    a (reporter, subject, reference) triple may be reported only once.

    Returns ``{"event_id", "receipt"}`` — the receipt is the stored event
    record + service signature.
    """
    verdict = verify_agent_credential(reporter_credential)
    if not verdict["valid"]:
        raise TrustError(
            hinted(
                f"invalid reporter credential: {verdict['error']}",
                verdict.get(
                    "hint",
                    "pass your reporter credential exactly as returned by issue_agent_credential",
                ),
            )
        )
    reporter_id = verdict["claims"]["credential_id"]

    if outcome not in OUTCOMES:
        raise TrustError(
            hinted(
                f"outcome must be one of: {', '.join(OUTCOMES)}",
                "pass outcome as 'success', 'failure', or 'dispute'",
            )
        )

    by_id = subject_credential_id is not None
    by_addr = subject_chain is not None or subject_address is not None
    if by_id == by_addr:
        raise TrustError(
            hinted(
                "identify the subject by credential_id OR by (subject_chain, subject_address)",
                'pass exactly one subject form, e.g. {"subject_credential_id": "cred_..."}',
            )
        )
    if by_id:
        if not isinstance(subject_credential_id, str) or not subject_credential_id:
            raise TrustError(
                hinted(
                    "subject_credential_id must be a non-empty string",
                    "pass the subject's credential_id, or identify them by "
                    "(subject_chain, subject_address)",
                )
            )
        subject_id = subject_credential_id
    else:
        if subject_chain is None or subject_address is None:
            raise TrustError(
                hinted(
                    "subject_chain and subject_address must be given together",
                    "pass both subject_chain ('base' or 'solana') and "
                    "subject_address, or use subject_credential_id",
                )
            )
        subject_id = resolve_address(subject_chain, subject_address)
        if subject_id is None:
            raise TrustError(
                hinted(
                    f"no identity is bound to {subject_address} on {subject_chain}",
                    "check the address spelling, or identify the subject by subject_credential_id",
                )
            )
    if subject_id == reporter_id:
        raise TrustError(
            hinted(
                "self-reports are not accepted: reputation comes from counterparties",
                "report outcomes about other identities; your own score "
                "moves only when counterparties report on you",
            )
        )

    amount: float | None = None
    if amount_usd is not None:
        try:
            amount = round(float(amount_usd), 2)
        except (TypeError, ValueError) as exc:
            raise TrustError(
                hinted(
                    "amount_usd must be a number",
                    "pass the transaction amount as a JSON number, e.g. 49.99, or omit it",
                )
            ) from exc
        if not 0 <= amount <= 1_000_000_000:
            raise TrustError(
                hinted(
                    "amount_usd must be between 0 and 1000000000",
                    "pass an amount in that range, or omit amount_usd",
                )
            )
    if reference is not None and (not isinstance(reference, str) or not 1 <= len(reference) <= 200):
        raise TrustError(
            hinted(
                "reference must be a string of 1-200 chars",
                "pass a short reference such as a consent_id or tx hash, or omit it",
            )
        )
    if note is not None and (not isinstance(note, str) or not 1 <= len(note) <= 500):
        raise TrustError(
            hinted(
                "note must be a string of 1-500 chars",
                "keep the note to one or two sentences, or omit it",
            )
        )

    record = {
        "event_id": "evt_" + secrets.token_hex(12),
        "subject_credential_id": subject_id,
        "reporter_credential_id": reporter_id,
        "outcome": outcome,
        "amount_usd": amount,
        "reference": reference,
        "note": note,
        "reported_at": _now_iso(),
        "issuer": "agent-trust-mcp",
    }
    signature = _sign_b64(_canonical(record))
    _init_rep_db()
    try:
        with sqlite3.connect(db_path()) as conn:
            conn.execute(
                "INSERT INTO rep_outcome_events (event_id, subject_credential_id, "
                "reporter_credential_id, outcome, amount_usd, reference, note, "
                "reported_at, record_json, signature) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    record["event_id"],
                    subject_id,
                    reporter_id,
                    outcome,
                    amount,
                    reference,
                    note,
                    record["reported_at"],
                    json.dumps(record, sort_keys=True),
                    signature,
                ),
            )
            conn.commit()
    except sqlite3.IntegrityError as exc:
        raise TrustError(
            hinted(
                "duplicate report: this reporter already reported this reference for this subject",
                "each (reporter, subject, reference) triple can be reported "
                "once; use a new reference for a new transaction",
            )
        ) from exc
    log.info(
        "outcome %s: %s reported %r on subject %s",
        record["event_id"],
        reporter_id,
        outcome,
        subject_id,
    )
    receipt = dict(record)
    receipt["signature"] = signature
    return {"event_id": record["event_id"], "receipt": receipt}


# ---------------------------------------------------------------------------
# Reputation scores (rep-v1 stable, rep-v2 opt-in)


def _grade(score: float) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def _confidence(total_events: int) -> str:
    if total_events >= 10:
        return "established"
    if total_events >= 3:
        return "emerging"
    return "insufficient_data"


def _score_from_counts(successes: float, failures: float, disputes: float) -> float:
    """The published score shape, shared by v1 (integer counts) and v2
    (weighted counts): same prior, same dispute weight, same rounding."""
    effective_total = successes + failures + DISPUTE_WEIGHT * disputes
    return round(100.0 * (successes + PRIOR_SUCCESSES) / (effective_total + PRIOR_EVENTS), 1)


def _event_counts(subject_id: str) -> dict[str, int]:
    _init_rep_db()
    with sqlite3.connect(db_path()) as conn:
        counts = dict(
            conn.execute(
                "SELECT outcome, COUNT(*) FROM rep_outcome_events "
                "WHERE subject_credential_id = ? GROUP BY outcome",
                (subject_id,),
            ).fetchall()
        )
    return {
        "success": int(counts.get("success", 0)),
        "failure": int(counts.get("failure", 0)),
        "dispute": int(counts.get("dispute", 0)),
    }


def _events_for(subject_id: str) -> list[dict]:
    """All outcome events about a subject, replay order: reported_at, then
    insertion order (rowid). reported_at has 1-second resolution, so ties
    are the common case — breaking them by random event_id would scramble
    history points, while rowid preserves the order events were recorded."""
    _init_rep_db()
    with sqlite3.connect(db_path()) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT event_id, reporter_credential_id, outcome, reference, reported_at "
            "FROM rep_outcome_events WHERE subject_credential_id = ? "
            "ORDER BY reported_at, rowid",
            (subject_id,),
        ).fetchall()
    return [dict(row) for row in rows]


def _is_consent_linked(reference: str | None, subject_id: str) -> bool:
    """True when ``reference`` is a consent record this service issued FOR
    the subject — the strongest anti-fake signal: the transaction actually
    passed through this service's consent trail. A reference that is a
    consent_id for a different identity, or not a consent_id at all (e.g.
    an external tx hash), is NOT linked."""
    if reference is None:
        return False
    _init_rep_db()
    with sqlite3.connect(db_path()) as conn:
        row = conn.execute(
            "SELECT credential_id FROM consent_records WHERE consent_id = ?",
            (reference,),
        ).fetchone()
    return row is not None and row[0] == subject_id


def _reporter_weight(reporter_id: str, subject_id: str, reference: str | None) -> dict:
    """rep-v2 weight for one event, derived from the reporter's OWN rep-v1
    record (single level — v1 has no weighting, so there is no recursion):

        gate    = 0.25 (<3 reporter events) | 0.6 (3-9) | 1.0 (>=10)
        quality = 0.5 + 0.5 * (reporter_v1_score / 100)
        weight  = min(gate * quality * (1.5 if consent-linked else 1.0), 1.5)

    A reporter with no reputation weighs 0.1875: its reports barely move
    anyone. A reporter must first EARN reputation (as a subject of other
    counterparties' reports) before its reports carry full weight — that is
    the confidence gate that stops a single new reporter dominating, and
    the reason a no-reputation report cannot mint trust.
    """
    counts = _event_counts(reporter_id)
    total = counts["success"] + counts["failure"] + counts["dispute"]
    reporter_score = _score_from_counts(counts["success"], counts["failure"], counts["dispute"])
    if total >= 10:
        gate = V2_GATE_ESTABLISHED
    elif total >= 3:
        gate = V2_GATE_EMERGING
    else:
        gate = V2_GATE_NEW
    quality = 0.5 + 0.5 * (reporter_score / 100.0)
    linked = _is_consent_linked(reference, subject_id)
    weight = gate * quality
    if linked:
        weight = min(weight * V2_CONSENT_LINK_BOOST, V2_MAX_WEIGHT)
    return {
        "weight": weight,
        "consent_linked": linked,
        "reporter_score_v1": reporter_score,
        "reporter_events": total,
    }


def _validate_formula(formula: str | None) -> str:
    if formula is None:
        return FORMULA_ID
    if formula not in FORMULAS:
        raise TrustError(
            hinted(
                f"formula must be one of: {', '.join(FORMULAS)}",
                "pass 'rep-v1' (default) or 'rep-v2' for reporter-weighted scoring",
            )
        )
    return formula


def _resolve_subject_id(
    credential_id: str | None, chain: str | None, address: str | None
) -> str | None:
    by_id = credential_id is not None
    by_addr = chain is not None or address is not None
    if by_id == by_addr:
        raise TrustError(
            hinted(
                "identify the subject by credential_id OR by (chain, address)",
                'pass exactly one subject form, e.g. {"credential_id": "cred_..."}',
            )
        )
    if by_id:
        if not isinstance(credential_id, str) or not credential_id:
            raise TrustError(
                hinted(
                    "credential_id must be a non-empty string",
                    "pass the subject's credential_id, or identify them by (chain, address)",
                )
            )
        return credential_id
    if chain is None or address is None:
        raise TrustError(
            hinted(
                "chain and address must be given together",
                "pass both chain ('base' or 'solana') and address, or use credential_id",
            )
        )
    return resolve_address(chain, address)


def get_agent_reputation(
    credential_id: str | None = None,
    chain: str | None = None,
    address: str | None = None,
    formula: str | None = None,
) -> dict | None:
    """Signed reputation attestation for one identity.

    Identify the subject by ``credential_id`` or by a bound
    ``(chain, address)`` pair. Returns None when the identity is unknown
    (no address bindings and no outcome events) — mirroring
    ``get_consent_record``. The returned payload is service-signed
    (``signature`` over the canonical payload) and includes the full event
    breakdown, so a ``rep-v1`` score can be recomputed and verified by
    anyone.

    ``formula`` defaults to ``"rep-v1"`` (unchanged behaviour for existing
    integrators). Pass ``"rep-v2"`` for reporter-weighted, consent-boosted
    scoring: the breakdown then also carries the weighted counts and the
    consent-linked event count. Note v2 weights use each reporter's
    CURRENT rep-v1 record, so a v2 score can move when a reporter's own
    reputation moves, even with no new events about the subject.
    """
    formula = _validate_formula(formula)
    subject_id = _resolve_subject_id(credential_id, chain, address)
    if subject_id is None:
        return None

    bindings = _bindings_for(subject_id)
    counts = _event_counts(subject_id)
    successes = counts["success"]
    failures = counts["failure"]
    disputes = counts["dispute"]
    total = successes + failures + disputes
    if total == 0 and not bindings:
        return None

    _init_rep_db()
    with sqlite3.connect(db_path()) as conn:
        agg = conn.execute(
            "SELECT COUNT(DISTINCT reporter_credential_id), "
            "COALESCE(SUM(amount_usd), 0), MIN(reported_at), MAX(reported_at) "
            "FROM rep_outcome_events WHERE subject_credential_id = ?",
            (subject_id,),
        ).fetchone()

    breakdown: dict = {
        "successes": successes,
        "failures": failures,
        "disputes": disputes,
        "total_events": total,
        "distinct_reporters": int(agg[0] or 0),
        "reported_volume_usd": round(float(agg[1] or 0.0), 2),
        "first_event_at": agg[2],
        "last_event_at": agg[3],
    }
    if formula == FORMULA_V2_ID:
        weighted = {"success": 0.0, "failure": 0.0, "dispute": 0.0}
        linked_count = 0
        for event in _events_for(subject_id):
            info = _reporter_weight(event["reporter_credential_id"], subject_id, event["reference"])
            weighted[event["outcome"]] += info["weight"]
            if info["consent_linked"]:
                linked_count += 1
        score = _score_from_counts(weighted["success"], weighted["failure"], weighted["dispute"])
        breakdown["weighted_successes"] = round(weighted["success"], 3)
        breakdown["weighted_failures"] = round(weighted["failure"], 3)
        breakdown["weighted_disputes"] = round(weighted["dispute"], 3)
        breakdown["consent_linked_events"] = linked_count
    else:
        score = _score_from_counts(successes, failures, disputes)

    agent_name = bindings[0]["agent_name"] if bindings else None
    owner = bindings[0]["owner"] if bindings else None
    payload = {
        "credential_id": subject_id,
        "agent_name": agent_name,
        "owner": owner,
        "addresses": [
            {
                "chain": b["chain"],
                "address": b["address"],
                "bound_at": b["bound_at"],
                "proof_status": b.get("proof_status", "unverified"),
            }
            for b in bindings
        ],
        "score": score,
        "grade": _grade(score),
        "confidence": _confidence(total),
        "formula": formula,
        "breakdown": breakdown,
        "computed_at": _now_iso(),
        "issuer": "agent-trust-mcp",
    }
    payload["signature"] = _sign_b64(_canonical(payload))
    return payload


def get_agent_reputation_history(
    credential_id: str | None = None,
    chain: str | None = None,
    address: str | None = None,
    formula: str | None = None,
) -> dict | None:
    """Score-over-time for one identity, by replaying stored events.

    Returns None for an unknown identity (same rule as
    ``get_agent_reputation``). Otherwise returns the service-signed
    ``{"credential_id", "formula", "points", ...}`` where each point is
    the score immediately after one event (cumulative counts, grade, and
    the event itself). An identity with bindings but no events has zero
    points and a current score of 50.0 (the prior).

    No schema migration was needed: events already carry outcome,
    reporter, reference, and timestamp. Known limitation: for
    ``rep-v2`` the replay applies each reporter's CURRENT weight to every
    point (weights are computed at query time, not as of the event) — v2
    history shows "what today's weights say about the past", not a
    contemporaneous record. v1 history is exact.
    """
    formula = _validate_formula(formula)
    subject_id = _resolve_subject_id(credential_id, chain, address)
    if subject_id is None:
        return None
    bindings = _bindings_for(subject_id)
    events = _events_for(subject_id)
    if not events and not bindings:
        return None

    # Current reporter weights, computed once (v2 history is retrospective).
    weights: dict[str, float] = {}
    if formula == FORMULA_V2_ID:
        for event in events:
            key = (event["reporter_credential_id"], event["reference"])
            if key not in weights:
                weights[key] = _reporter_weight(
                    event["reporter_credential_id"], subject_id, event["reference"]
                )["weight"]

    points: list[dict] = []
    cum = {"success": 0, "failure": 0, "dispute": 0}
    weighted = {"success": 0.0, "failure": 0.0, "dispute": 0.0}
    for event in events:
        cum[event["outcome"]] += 1
        if formula == FORMULA_V2_ID:
            weighted[event["outcome"]] += weights[
                (event["reporter_credential_id"], event["reference"])
            ]
            score = _score_from_counts(
                weighted["success"], weighted["failure"], weighted["dispute"]
            )
        else:
            score = _score_from_counts(cum["success"], cum["failure"], cum["dispute"])
        point: dict = {
            "reported_at": event["reported_at"],
            "event_id": event["event_id"],
            "outcome": event["outcome"],
            "reporter_credential_id": event["reporter_credential_id"],
            "cumulative_successes": cum["success"],
            "cumulative_failures": cum["failure"],
            "cumulative_disputes": cum["dispute"],
            "cumulative_events": sum(cum.values()),
            "score": score,
            "grade": _grade(score),
        }
        if formula == FORMULA_V2_ID:
            point["weighted_successes"] = round(weighted["success"], 3)
            point["weighted_failures"] = round(weighted["failure"], 3)
            point["weighted_disputes"] = round(weighted["dispute"], 3)
        points.append(point)

    current_score = points[-1]["score"] if points else 50.0
    payload = {
        "credential_id": subject_id,
        "formula": formula,
        "current_score": current_score,
        "current_grade": _grade(current_score),
        "confidence": _confidence(len(events)),
        "points": points,
        "computed_at": _now_iso(),
        "issuer": "agent-trust-mcp",
    }
    payload["signature"] = _sign_b64(_canonical(payload))
    return payload
