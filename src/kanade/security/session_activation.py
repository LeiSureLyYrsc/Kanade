"""Session activation proof format (contract ``session-activation-v1``).

This module is the *only* place where the session-activation wire encoding and
canonical signed message are built.  Both API handlers and (future) sidecars
reproduce the exact same bytes from here, so the format cannot drift.

Hard rules (see ``contracts/session-activation-v1.md``):

* ``channel_binding`` on the wire is the strict, unpadded base64url encoding of
  exactly 32 bytes -- the SHA-256-sized TLS exporter digest of the one encrypted
  connection both participants claim to share.  It is a *digest*: the server
  never accepts an arbitrary client-selected target, address or label.
* ``ticket_sha256`` is the lowercase ASCII hex SHA-256 of the UTF-8 ticket
  string (the same digest the server stores), never the ticket itself.
* The signed message is the domain-separation prefix
  ``"kanade.session-activation.v1\\n"`` followed by canonical JSON (sorted keys,
  compact separators) of exactly nine top-level fields.  A bearer token or a
  ticket alone is never proof of key possession; the Ed25519 signature over
  this message is.

Nothing here logs or returns secrets; decode failures raise ``ValueError``
with static messages that never echo the offending input.
"""

from __future__ import annotations

import base64
import binascii
import re
from typing import Final

from kanade.security.identity import (
    b64encode,
    canonical_json,
    decode_signature,
    message_bytes,
)

__all__ = [
    "ACTIVATION_MESSAGE_PREFIX",
    "ACTIVATION_MESSAGE_VERSION",
    "CHANNEL_BINDING_BYTES",
    "ROLES",
    "activation_message",
    "activation_message_bytes",
    "canonical_proof",
    "channel_binding_hex",
    "is_channel_binding_hex",
]

#: Domain separation prefix; the signed payload is ``prefix + canonical JSON``.
ACTIVATION_MESSAGE_PREFIX: Final[str] = "kanade.session-activation.v1\n"

#: Only version 1 exists; the field is signed so a downgrade is detectable.
ACTIVATION_MESSAGE_VERSION: Final[int] = 1

#: A SHA-256-sized TLS exporter digest: exactly 32 bytes.
CHANNEL_BINDING_BYTES: Final[int] = 32

ROLES: Final[tuple[str, ...]] = ("host", "client")

#: Strict unpadded base64url alphabet (no whitespace, no padding, no ``+/``).
_B64URL_RE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9_-]+")

#: Lowercase hex SHA-256 digest, exactly 64 characters.
_HEX_DIGEST_RE: Final[re.Pattern[str]] = re.compile(r"[0-9a-f]{64}")


def channel_binding_hex(value: str) -> str:
    """Strict-decode a wire ``channel_binding`` to its lowercase hex digest.

    The wire form is the *canonical* unpadded base64url encoding of exactly
    32 bytes.  Anything else -- padding, standard-alphabet characters,
    whitespace, a wrong decoded length, an empty or oversized string, or a
    non-canonical spelling whose unused tail bits are not zero (which a
    plain decoder silently ignores) -- is refused with a ``ValueError``
    whose message never contains the input.  Exactly one spelling of any
    given digest is accepted, so the wire value, the stored hex and the
    signed message can never disagree about which binding was presented.
    """

    if not isinstance(value, str):
        raise ValueError("channel_binding must be a string")
    if not value or len(value) > 64:
        raise ValueError("channel_binding must be a base64url digest")
    if not _B64URL_RE.fullmatch(value):
        raise ValueError("channel_binding must be unpadded base64url")
    padding = "=" * ((-len(value)) % 4)
    try:
        raw = base64.urlsafe_b64decode(value + padding)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("channel_binding is not valid base64url") from exc
    if len(raw) != CHANNEL_BINDING_BYTES:
        raise ValueError("channel_binding must decode to 32 bytes")
    canonical = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    if canonical != value:
        # Non-zero ignored tail bits: a second spelling of the same bytes.
        raise ValueError("channel_binding is not the canonical base64url spelling")
    return raw.hex()


def canonical_proof(proof: str) -> str:
    """Validate an Ed25519 proof as the canonical base64 wire form.

    The wire form is standard-alphabet, padded base64 of exactly 64 bytes --
    the single spelling :func:`kanade.security.identity.b64encode` produces.
    Lenient spellings (URL-safe alphabet, missing padding, embedded
    whitespace, ignored tail bits) are refused so that the proof checked is
    byte-identical to the proof transmitted.  Returns the validated proof;
    raises ``ValueError`` with a static message on any deviation.
    """

    if not isinstance(proof, str):
        raise ValueError("proof must be a string")
    try:
        raw = decode_signature(proof)
    except (ValueError, TypeError) as exc:
        raise ValueError("proof is not a base64 Ed25519 signature") from exc
    if b64encode(raw) != proof:
        raise ValueError("proof is not the canonical base64 spelling")
    return proof


def is_channel_binding_hex(value: str) -> bool:
    """True when ``value`` is already a lowercase hex SHA-256 digest."""

    return isinstance(value, str) and bool(_HEX_DIGEST_RE.fullmatch(value))


def activation_message(
    *,
    session_id: str,
    role: str,
    client_installation_id: str,
    host_installation_id: str,
    client_key_version: int,
    host_key_version: int,
    ticket_sha256: str,
    channel_binding: str,
) -> str:
    """Canonical signed string for one activation.

    Exactly nine top-level fields, sorted ASCII keys, compact separators,
    prefixed with the domain separator.  ``channel_binding`` and
    ``ticket_sha256`` are lowercase hex digests; identifiers and key versions
    are derived server-side from locked rows, so a signature can only ever
    attest the caller's own session scope.
    """

    if role not in ROLES:
        raise ValueError("role must be 'host' or 'client'")
    if not is_channel_binding_hex(channel_binding):
        raise ValueError("channel_binding must be a lowercase hex digest")
    if not is_channel_binding_hex(ticket_sha256):
        raise ValueError("ticket_sha256 must be a lowercase hex digest")
    document = {
        "channel_binding": str(channel_binding),
        "client_installation_id": str(client_installation_id),
        "client_key_version": int(client_key_version),
        "host_installation_id": str(host_installation_id),
        "host_key_version": int(host_key_version),
        "role": str(role),
        "session_id": str(session_id),
        "ticket_sha256": str(ticket_sha256),
        "version": ACTIVATION_MESSAGE_VERSION,
    }
    return ACTIVATION_MESSAGE_PREFIX + canonical_json(document)


def activation_message_bytes(**kwargs: object) -> bytes:
    """The exact bytes to sign/verify for :func:`activation_message`."""

    return message_bytes(activation_message(**kwargs))  # type: ignore[arg-type]
