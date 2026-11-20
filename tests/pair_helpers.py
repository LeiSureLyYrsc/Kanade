"""Helpers for the M1 pairing tests.

These build their state directly through the persistence/identity/security lanes
(never through the pairing API) so a failure in the code under test cannot be
masked by a fixture that used the same endpoint.

Nothing here commits fixtures' own transactions; callers commit.
"""

from __future__ import annotations

import base64

from sqlalchemy.orm import Session

from kanade.persistence import identity as store
from kanade.security import identity as sec

__all__ = [
    "device_auth",
    "new_installation",
    "new_user",
    "sign_decision",
    "token_for",
]


def new_user(db: Session, login: str, password: str = "correct horse battery"):
    """Provision an account and commit it."""

    user = store.create_user(db, login=login, password=password, display_name=login)
    db.commit()
    return user


def new_installation(db: Session, user, role: str, label: str, *, keypair=None):
    """Create a host/client installation with a real Ed25519 keypair.

    Returns ``(installation, private_seed_b64)``.
    """

    public_key, private_seed = keypair or sec.build_keypair()
    installation = store.create_installation(
        db,
        owner_id=user.id,
        role=role,
        public_key=public_key,
        key_version=1,
        label=label,
    )
    db.commit()
    return installation, private_seed


def token_for(db: Session, user, installation) -> str:
    """Issue a device-bound access token (the only kind pairing accepts)."""

    issued = store.issue_tokens(db, user_id=user.id, installation_id=installation.id)
    db.commit()
    return issued.access_token


def device_auth(db: Session, user, installation) -> dict[str, str]:
    """``Authorization`` header value for a device-bound principal."""

    return {"Authorization": f"Bearer {token_for(db, user, installation)}"}


def sign_decision(
    private_seed_b64: str,
    *,
    request_id: str,
    nonce: str,
    decision: str,
    expires_at: int,
    installation_id: str,
    host_id: str,
) -> str:
    """Sign exactly the bytes the server verifies.

    Uses ``security.identity.decision_message`` -- the single canonical payload --
    so the test proves the *server* delegates to the shared format rather than
    to a private copy.
    """

    message = sec.decision_message(
        request_id=request_id,
        nonce=nonce,
        decision=decision,
        expires_at=expires_at,
        installation_id=installation_id,
        host_id=host_id,
    )
    return sec.sign_message(private_seed_b64, message.encode("utf-8"))


def public_key_b64(private_seed_b64: str) -> str:  # pragma: no cover - convenience
    """Derive the base64 public key from a stored seed (unused helper)."""

    seed = base64.b64decode(private_seed_b64)
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    private = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
    raw = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return sec.encode_public_key(raw)