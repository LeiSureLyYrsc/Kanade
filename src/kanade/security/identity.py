"""Cryptographic primitives and canonical message formats for Kanade identity.

This module is the *only* place where password hashing, Ed25519 proof checking and
opaque token generation are implemented.  Everything else (API handlers, CLI,
sidecars) calls into it so that the wire format cannot drift.

Hard dependencies (imported at module import time, declared in ``pyproject``):

    argon2-cffi   Argon2id password hashing (``argon2.PasswordHasher``)
    cryptography  Ed25519 sign/verify (``cryptography.hazmat``)

Public contract (M1, frozen -- see PLAN.md sections 3 and 4):

    hash_password(password: str) -> str
        Argon2id (PHC string, ``$argon2id$v=19$m=...,t=...,p=...$salt$hash``).

    verify_password(password_hash: str, password: str) -> bool
        Never raises; returns ``False`` for malformed hashes or wrong passwords.
        The stored hash selects the Argon2 variant; callers never pass a type.

    verify_signature(public_key: str, message: bytes, proof: str) -> bool
        ``public_key`` is base64 of the raw 32 byte Ed25519 public key,
        ``proof`` is base64 of the raw 64 byte Ed25519 signature.
        Never raises; returns ``False`` for any malformed input.

Tokens are opaque random strings (never JWTs):

    access token  ``kat_`` + 32 random bytes, TTL 600 s
    refresh token ``krt_`` + 48 random bytes, rotated on every use

Only SHA-256 digests of tokens are stored (``token_hash``).

Canonical signed payloads are deterministic JSON (UTF-8, sorted keys, no
whitespace, no trailing newline).  The exact string that must be signed is
returned to clients as ``Challenge.canonical_message``; the helpers below
reproduce it locally for tests, sidecars and the host confirmation window.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import secrets
import time
import unicodedata
from typing import Any, Final, Mapping

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from argon2.low_level import Type as Argon2Type
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

try:  # argon2-cffi >= 23.1 renamed InvalidHash to InvalidHashError
    from argon2.exceptions import InvalidHashError as _InvalidHashError
except ImportError:  # pragma: no cover - older argon2-cffi
    from argon2.exceptions import InvalidHash as _InvalidHashError  # type: ignore[attr-defined,no-redef]

__all__ = [
    "ACCESS_TOKEN_PREFIX",
    "ACCESS_TOKEN_TTL_SECONDS",
    "CHALLENGE_TTL_SECONDS",
    "ED25519_PUBLIC_KEY_LEN",
    "ED25519_SIGNATURE_LEN",
    "REFRESH_TOKEN_PREFIX",
    "REFRESH_TOKEN_TTL_SECONDS",
    "b64decode",
    "b64encode",
    "build_keypair",
    "canonical_json",
    "canonicalize_public_key",
    "constant_time_compare",
    "decision_message",
    "decode_public_key",
    "decode_signature",
    "device_login_message",
    "enrollment_message",
    "encode_public_key",
    "generate_nonce",
    "hash_password",
    "make_access_token",
    "make_refresh_token",
    "message_bytes",
    "new_id",
    "normalize_login",
    "password_needs_rehash",
    "public_key_fingerprint",
    "public_key_spellings",
    "sign_message",
    "token_hash",
    "utc_now",
    "utc_now_ts",
    "verify_password",
    "verify_signature",
]

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

ACCESS_TOKEN_TTL_SECONDS: Final[int] = 600
"""Access tokens live 10 minutes (PLAN section 4)."""

REFRESH_TOKEN_TTL_SECONDS: Final[int] = 30 * 24 * 60 * 60
"""Refresh tokens live 30 days from their last rotation."""

CHALLENGE_TTL_SECONDS: Final[int] = 120
"""Short lived enrollment / device-login challenges (PLAN section 4)."""

ACCESS_TOKEN_PREFIX: Final[str] = "kat_"
REFRESH_TOKEN_PREFIX: Final[str] = "krt_"

ED25519_PUBLIC_KEY_LEN: Final[int] = 32
ED25519_SIGNATURE_LEN: Final[int] = 64

# Argon2id parameters (OWASP "second recommended" profile, ~64 MiB).
ARGON2_TIME_COST: Final[int] = 3
ARGON2_MEMORY_COST_KIB: Final[int] = 65536
ARGON2_PARALLELISM: Final[int] = 4
ARGON2_HASH_LEN: Final[int] = 32
ARGON2_SALT_LEN: Final[int] = 16

ENROLLMENT_MESSAGE_TYPE: Final[str] = "kanade.installation.enrollment"
DEVICE_LOGIN_MESSAGE_TYPE: Final[str] = "kanade.device.login"
DECISION_MESSAGE_TYPE: Final[str] = "kanade.pair.decision"
MESSAGE_AUDIENCE: Final[str] = "kanade"
MESSAGE_VERSION: Final[int] = 1

INSTALLATION_ROLES: Final[tuple[str, ...]] = ("host", "client")
PAIR_DECISIONS: Final[tuple[str, ...]] = ("approve", "deny")


# --------------------------------------------------------------------------- #
# Clock / identifiers
# --------------------------------------------------------------------------- #


def utc_now() -> int:
    """Current UTC time as integer Unix seconds.

    All Kanade timestamps are integer Unix seconds in UTC; there is exactly one
    place (here) that reads the clock for identity code paths.
    """
    return int(time.time())


def utc_now_ts() -> int:
    """Alias of :func:`utc_now` (kept for readability at call sites)."""
    return utc_now()


def new_id() -> str:
    """Opaque identifier: a random (uuid4) 36 character string."""
    import uuid

    return str(uuid.uuid4())


def normalize_login(login: str) -> str:
    """Return the canonical lookup form of a login (NFKC + strip + casefold)."""
    if not isinstance(login, str):
        raise TypeError("login must be a string")
    return unicodedata.normalize("NFKC", login).strip().casefold()


def generate_nonce() -> str:
    """32 random bytes, base64url without padding (43 characters)."""
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")


def make_access_token() -> str:
    """Opaque access token: ``kat_`` + 32 random bytes (base64url)."""
    return ACCESS_TOKEN_PREFIX + base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")


def make_refresh_token() -> str:
    """Opaque refresh token: ``krt_`` + 48 random bytes (base64url)."""
    return REFRESH_TOKEN_PREFIX + base64.urlsafe_b64encode(secrets.token_bytes(48)).rstrip(b"=").decode("ascii")


def token_hash(token: str) -> str:
    """SHA-256 hex digest of a token; only this value is persisted."""
    if not isinstance(token, str):
        raise TypeError("token must be a string")
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def constant_time_compare(left: str, right: str) -> bool:
    """Constant time string comparison (used for token/digest comparisons)."""
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


# --------------------------------------------------------------------------- #
# Base64 helpers
# --------------------------------------------------------------------------- #


def b64encode(data: bytes) -> str:
    """Standard base64 with padding (what keys and proofs use on the wire)."""
    if isinstance(data, (bytearray, memoryview)):
        data = bytes(data)
    if not isinstance(data, bytes):
        raise TypeError("b64encode expects bytes")
    return base64.b64encode(data).decode("ascii")


def b64decode(value: str) -> bytes:
    """Decode base64 (standard or url-safe, padding optional).

    Raises ``ValueError`` for anything that is not decodable base64.
    """
    if not isinstance(value, str):
        raise ValueError("expected a base64 string")
    compact = "".join(value.split())
    if not compact:
        raise ValueError("expected a non-empty base64 string")
    normalized = compact.replace("-", "+").replace("_", "/")
    padding = (-len(normalized)) % 4
    if padding:
        normalized += "=" * padding
    try:
        return base64.b64decode(normalized, validate=True)
    except (binascii.Error, ValueError) as exc:  # pragma: no cover - defensive
        raise ValueError("invalid base64 value") from exc


def encode_public_key(raw: bytes) -> str:
    """Encode a raw 32 byte Ed25519 public key as canonical base64."""
    if isinstance(raw, (bytearray, memoryview)):
        raw = bytes(raw)
    if not isinstance(raw, bytes) or len(raw) != ED25519_PUBLIC_KEY_LEN:
        raise ValueError(f"Ed25519 public keys are {ED25519_PUBLIC_KEY_LEN} raw bytes")
    return b64encode(raw)


def decode_public_key(public_key: str) -> bytes:
    """Decode a base64 Ed25519 public key; raises ``ValueError`` when malformed."""
    raw = b64decode(public_key)
    if len(raw) != ED25519_PUBLIC_KEY_LEN:
        raise ValueError(f"Ed25519 public keys are {ED25519_PUBLIC_KEY_LEN} raw bytes")
    return raw


def canonicalize_public_key(public_key: str) -> str:
    """Return the one canonical spelling of a public key.

    :func:`b64decode` deliberately accepts whitespace, URL-safe characters,
    missing padding and non-canonical pad bits, so the *same* key has many
    textual spellings.  Identity code must never persist those verbatim: a
    second spelling would slip past the ``(owner_id, public_key)`` uniqueness
    constraint and register a duplicate installation for one key.  Decoding and
    re-encoding yields the single standard-alphabet, padded form, which is what
    is stored, compared and signed.

    Raises ``ValueError`` for anything that is not a 32 byte Ed25519 key.
    """
    return encode_public_key(decode_public_key(public_key))


def public_key_spellings(public_key: str) -> frozenset[str]:
    """Diagnostic helper: every spelling that decodes to the same key.

    Used by tests to prove alternate spellings collapse to one installation.
    Not used by request handling.
    """
    raw = decode_public_key(public_key)
    standard = b64encode(raw)
    return frozenset(
        {
            standard,
            standard.rstrip("="),
            standard.replace("+", "-").replace("/", "_"),
            standard.replace("+", "-").replace("/", "_").rstrip("="),
            " ".join(standard[i : i + 8] for i in range(0, len(standard), 8)),
            f"  {standard}\n",
        }
    )


def decode_signature(proof: str) -> bytes:
    """Decode a base64 Ed25519 signature; raises ``ValueError`` when malformed."""
    raw = b64decode(proof)
    if len(raw) != ED25519_SIGNATURE_LEN:
        raise ValueError(f"Ed25519 signatures are {ED25519_SIGNATURE_LEN} raw bytes")
    return raw


def public_key_fingerprint(public_key: str) -> str:
    """Stable, human comparable fingerprint of an installation public key.

    ``SHA-256(raw key)`` as uppercase hex.  This is what the host confirmation
    window shows; it is a digest, not the key itself.
    """
    return hashlib.sha256(decode_public_key(public_key)).hexdigest().upper()


# --------------------------------------------------------------------------- #
# Password hashing (Argon2id)
# --------------------------------------------------------------------------- #

# One module-level hasher carries the parameters once; it also determines the
# Argon2 variant for hashing (ID) and reads the variant back out of the PHC
# string when verifying, so no caller ever has to pass a Type.
_password_hasher = PasswordHasher(
    time_cost=ARGON2_TIME_COST,
    memory_cost=ARGON2_MEMORY_COST_KIB,
    parallelism=ARGON2_PARALLELISM,
    hash_len=ARGON2_HASH_LEN,
    salt_len=ARGON2_SALT_LEN,
    type=Argon2Type.ID,
)


def hash_password(password: str) -> str:
    """Hash a password with Argon2id and return the PHC encoded string."""
    if not isinstance(password, str):
        raise TypeError("password must be a string")
    if not password:
        raise ValueError("password must not be empty")
    return _password_hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Verify ``password`` against an Argon2id PHC string.

    Argument order is ``(password_hash, password)`` on purpose: callers cannot
    mix up the stored hash and the presented secret when using keywords.
    Returns ``False`` (never raises) for empty or malformed input.
    """
    if not isinstance(password_hash, str) or not password_hash:
        return False
    if not isinstance(password, str) or not password:
        return False
    try:
        return _password_hasher.verify(password_hash, password) is True
    except (VerificationError, _InvalidHashError, TypeError, ValueError):
        # VerifyMismatchError is a VerificationError; malformed PHC strings,
        # non-Argon2 hashes and unicode edge cases all land here.
        return False
    except Exception:  # pragma: no cover - defensive: never raise from verify
        # e.g. argon2.exceptions.UnsupportedParametersError on constrained hosts
        return False


def password_needs_rehash(password_hash: str) -> bool:
    """True when a stored hash used different (weaker) Argon2 parameters."""
    if not isinstance(password_hash, str) or not password_hash:
        return True
    try:
        return _password_hasher.check_needs_rehash(password_hash)
    except (_InvalidHashError, TypeError, ValueError):
        return True


# --------------------------------------------------------------------------- #
# Ed25519 signatures
# --------------------------------------------------------------------------- #


def verify_signature(public_key: str, message: bytes, proof: str) -> bool:
    """Verify an Ed25519 proof over ``message`` for a base64 ``public_key``.

    Arguments:
        public_key: base64 of the raw 32 byte public key (44 characters).
        message:    exact bytes that were signed (UTF-8 of the canonical string).
        proof:      base64 of the raw 64 byte signature (88 characters).

    Returns ``True`` only for a valid signature.  Malformed keys, malformed
    proofs, wrong key lengths and verification failures all return ``False`` --
    this function never raises, so it is safe to call from request handlers.
    """
    if not isinstance(public_key, str) or not isinstance(proof, str):
        return False
    if not isinstance(message, (bytes, bytearray, memoryview)):
        return False
    try:
        key_bytes = decode_public_key(public_key)
        signature = decode_signature(proof)
    except (ValueError, TypeError):
        return False
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(key_bytes).verify(signature, bytes(message))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def build_keypair() -> tuple[str, str]:
    """Create an Ed25519 keypair: ``(public_key_b64, private_seed_b64)``.

    Used by tests, the CLI and the (future) companion sidecar bootstrap.  The
    private seed is 32 raw bytes; in real deployments it never leaves the device.
    """
    private = ed25519.Ed25519PrivateKey.generate()
    seed = private.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return encode_public_key(public), b64encode(seed)


def sign_message(private_key: str, message: bytes) -> str:
    """Sign ``message`` with a base64 32 byte Ed25519 seed; returns base64 proof."""
    if not isinstance(message, (bytes, bytearray, memoryview)):
        raise TypeError("message must be bytes")
    seed = b64decode(private_key)
    if len(seed) != 32:
        raise ValueError("Ed25519 private seeds are 32 raw bytes")
    private = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
    return b64encode(private.sign(bytes(message)))


# --------------------------------------------------------------------------- #
# Canonical signed payloads
# --------------------------------------------------------------------------- #


def canonical_json(document: Mapping[str, Any]) -> str:
    """Deterministic JSON: sorted keys, compact separators, UTF-8 friendly."""
    if not isinstance(document, Mapping):
        raise TypeError("canonical_json expects a mapping")
    return json.dumps(
        dict(document),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def _check_role(role: str) -> str:
    if role not in INSTALLATION_ROLES:
        raise ValueError(f"role must be one of {INSTALLATION_ROLES}")
    return role


def enrollment_message(
    *,
    challenge_id: str,
    nonce: str,
    expires_at: int,
    user_id: str,
    role: str,
    public_key: str,
    key_version: int = 1,
    label: str | None = None,
) -> str:
    """Canonical string a client/host installation signs to register a key."""
    document = {
        "aud": MESSAGE_AUDIENCE,
        "v": MESSAGE_VERSION,
        "type": ENROLLMENT_MESSAGE_TYPE,
        "challenge_id": str(challenge_id),
        "nonce": str(nonce),
        "expires_at": int(expires_at),
        "user_id": str(user_id),
        "role": _check_role(str(role)),
        "public_key": str(public_key),
        "key_version": int(key_version),
        "label": None if label is None else str(label),
    }
    return canonical_json(document)


def device_login_message(
    *,
    challenge_id: str,
    nonce: str,
    expires_at: int,
    installation_id: str,
    user_id: str,
    role: str,
) -> str:
    """Canonical string an already registered installation signs to get tokens."""
    document = {
        "aud": MESSAGE_AUDIENCE,
        "v": MESSAGE_VERSION,
        "type": DEVICE_LOGIN_MESSAGE_TYPE,
        "challenge_id": str(challenge_id),
        "nonce": str(nonce),
        "expires_at": int(expires_at),
        "installation_id": str(installation_id),
        "user_id": str(user_id),
        "role": _check_role(str(role)),
    }
    return canonical_json(document)


def decision_message(
    *,
    request_id: str,
    nonce: str,
    decision: str,
    expires_at: int,
    installation_id: str,
    host_id: str | None = None,
) -> str:
    """Canonical string a host installation signs for a pair request decision."""
    if decision not in PAIR_DECISIONS:
        raise ValueError(f"decision must be one of {PAIR_DECISIONS}")
    document = {
        "aud": MESSAGE_AUDIENCE,
        "v": MESSAGE_VERSION,
        "type": DECISION_MESSAGE_TYPE,
        "request_id": str(request_id),
        "nonce": str(nonce),
        "decision": str(decision),
        "expires_at": int(expires_at),
        "installation_id": str(installation_id),
        "host_id": None if host_id is None else str(host_id),
    }
    return canonical_json(document)


def message_bytes(message: str) -> bytes:
    """The exact bytes to feed into :func:`sign_message` / :func:`verify_signature`."""
    if not isinstance(message, str):
        raise TypeError("message must be a string")
    return message.encode("utf-8")