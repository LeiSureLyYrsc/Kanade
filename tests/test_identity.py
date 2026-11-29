"""M1 identity tests: password hashing, signatures, tokens, enrollment, revocation.

Database tests run against PostgreSQL (see ``conftest``); they are skipped when
``KANADE_TEST_DATABASE_URL`` is not set, while the pure-crypto tests always run.
"""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from kanade.api import auth as auth_api
from kanade.persistence import identity as store
from kanade.security import identity as sec

# --------------------------------------------------------------------------- #
# Pure crypto layer (no database)
# --------------------------------------------------------------------------- #


def test_hash_password_produces_argon2id_phc_and_verifies() -> None:
    password_hash = sec.hash_password("correct horse battery staple")
    assert password_hash.startswith("$argon2id$v=19$m=")
    assert password_hash != "correct horse battery staple"
    assert "correct horse" not in password_hash
    assert sec.verify_password(password_hash, "correct horse battery staple") is True
    assert sec.verify_password(password_hash, "wrong password") is False


def test_verify_password_uses_high_level_hasher_with_type_inside_hash() -> None:
    """Regression: low_level.verify_secret requires a Type argument.

    A missing third argument made every verification fail, which would have
    locked every account out.  The high level API infers it from the PHC string,
    so a correct password must verify for each Argon2 variant argon2-cffi writes.
    """
    from argon2 import PasswordHasher
    from argon2.low_level import Type

    secret = "variant-check-password"
    for variant in (Type.ID, Type.I, Type.D):
        encoded = PasswordHasher(
            time_cost=1, memory_cost=1024, parallelism=1, type=variant
        ).hash(secret)
        prefix = {"ID": "$argon2id$", "I": "$argon2i$", "D": "$argon2d$"}[variant.name]
        assert encoded.startswith(prefix)
        assert sec.verify_password(encoded, secret) is True, f"{variant.name} must verify"
        assert sec.verify_password(encoded, secret + "x") is False


def test_password_needs_rehash_flags_weaker_parameters() -> None:
    from argon2 import PasswordHasher

    weak = PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1, hash_len=16).hash("pw")
    assert sec.password_needs_rehash(weak) is True
    assert sec.password_needs_rehash(sec.hash_password("pw")) is False
    assert sec.password_needs_rehash("garbage") is True


def test_hash_password_is_salted() -> None:
    first = sec.hash_password("same secret")
    second = sec.hash_password("same secret")
    assert first != second
    assert sec.verify_password(first, "same secret")
    assert sec.verify_password(second, "same secret")


@pytest.mark.parametrize(
    "bad_hash",
    ["", "not-a-hash", "$argon2id$v=19$m=65536,t=3,p=4$***$***", "$2b$12$abcdefghijklmnopqrstuv"],
)
def test_verify_password_rejects_malformed_hashes_without_raising(bad_hash: str) -> None:
    assert sec.verify_password(bad_hash, "whatever") is False


@pytest.mark.parametrize("bad", [None, 123, b"bytes"])  # type: ignore[list-item]
def test_verify_password_rejects_non_strings(bad: object) -> None:
    assert sec.verify_password(bad, "secret") is False  # type: ignore[arg-type]
    assert sec.verify_password(sec.hash_password("secret"), bad) is False  # type: ignore[arg-type]


def test_hash_password_rejects_empty_and_non_string() -> None:
    with pytest.raises(ValueError):
        sec.hash_password("")
    with pytest.raises(TypeError):
        sec.hash_password(b"bytes")  # type: ignore[arg-type]


def test_base64_roundtrip_uses_standard_alphabet() -> None:
    raw = bytes(range(32))
    encoded = sec.b64encode(raw)
    assert set(encoded) <= set(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
    )
    assert "-" not in encoded and "_" not in encoded
    assert sec.b64decode(encoded) == raw
    # url-safe input is accepted too, but output is always canonical standard b64
    urlsafe = encoded.replace("+", "-").replace("/", "_")
    assert sec.b64decode(urlsafe) == raw
    assert sec.b64decode(encoded.rstrip("=")) == raw


def test_decode_public_key_enforces_length() -> None:
    with pytest.raises(ValueError):
        sec.decode_public_key(sec.b64encode(b"too short"))
    with pytest.raises(ValueError):
        sec.decode_public_key("!!!not base64!!!")
    assert len(sec.decode_public_key(sec.encode_public_key(bytes(32)))) == 32


def test_canonicalize_public_key_collapses_every_spelling() -> None:
    """Lenient decoding means one key has many spellings; all must collapse."""
    public_key, _private = sec.build_keypair()
    canonical = sec.canonicalize_public_key(public_key)
    assert canonical == public_key  # build_keypair already emits canonical form
    for spelling in sec.public_key_spellings(public_key):
        assert sec.decode_public_key(spelling) == sec.decode_public_key(canonical)
        assert sec.canonicalize_public_key(spelling) == canonical


def test_canonicalize_public_key_rejects_invalid_input() -> None:
    for bad in ["", "not-base64", sec.b64encode(b"short"), "A" * 44, None, 42]:
        with pytest.raises((ValueError, TypeError)):
            sec.canonicalize_public_key(bad)  # type: ignore[arg-type]


def test_signature_roundtrip() -> None:
    public_key, private_key = sec.build_keypair()
    message = b"hello kanade"
    proof = sec.sign_message(private_key, message)
    assert sec.verify_signature(public_key, message, proof) is True


def test_signing_uses_standard_cryptography_ed25519() -> None:
    """The signing backend is `cryptography` only; verify against it directly."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    public_key, private_key = sec.build_keypair()
    seed = sec.b64decode(private_key)
    message = b"interop check"
    proof = sec.b64decode(sec.sign_message(private_key, message))

    raw_public = ed25519.Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    assert sec.b64encode(raw_public) == public_key
    ed25519.Ed25519PublicKey.from_public_bytes(raw_public).verify(proof, message)


def test_signature_rejects_tampered_message_key_and_proof() -> None:
    public_key, private_key = sec.build_keypair()
    other_public_key, _other_private = sec.build_keypair()
    message = b"enrollment payload"
    proof = sec.sign_message(private_key, message)
    assert sec.verify_signature(public_key, message + b" ", proof) is False
    assert sec.verify_signature(other_public_key, message, proof) is False
    assert sec.verify_signature(public_key, message, proof[:-4] + "AAAA") is False


@pytest.mark.parametrize(
    ("public_key", "proof"),
    [
        ("", ""),
        ("not-base64", "also-not-base64"),
        (sec.b64encode(bytes(31)), "A" * 88),
        ("A" * 44, sec.b64encode(bytes(63))),
        (None, None),
    ],
)
def test_verify_signature_never_raises(public_key: object, proof: object) -> None:
    assert sec.verify_signature(public_key, b"msg", proof) is False  # type: ignore[arg-type]


def test_verify_signature_rejects_non_bytes_message() -> None:
    public_key, private_key = sec.build_keypair()
    proof = sec.sign_message(private_key, b"x")
    assert sec.verify_signature(public_key, "x", proof) is False  # type: ignore[arg-type]


def test_tokens_have_type_prefixes_and_high_entropy() -> None:
    access_a, access_b = sec.make_access_token(), sec.make_access_token()
    refresh_a, refresh_b = sec.make_refresh_token(), sec.make_refresh_token()
    assert access_a.startswith(sec.ACCESS_TOKEN_PREFIX)
    assert refresh_a.startswith(sec.REFRESH_TOKEN_PREFIX)
    assert access_a != access_b
    assert refresh_a != refresh_b
    assert len(sec.token_hash(access_a)) == 64
    assert sec.token_hash(access_a) != sec.token_hash(access_b)


def test_token_ttl_constants_match_plan() -> None:
    assert sec.ACCESS_TOKEN_TTL_SECONDS == 600
    assert sec.REFRESH_TOKEN_TTL_SECONDS == 30 * 24 * 60 * 60
    assert sec.CHALLENGE_TTL_SECONDS <= 120


def test_new_id_is_uuid4_string() -> None:
    value = sec.new_id()
    assert isinstance(value, str)
    parsed = uuid.UUID(value)
    assert parsed.version == 4


def test_canonical_messages_are_deterministic_and_pinned() -> None:
    """The exact signed bytes are contract; changing them needs a version bump."""
    enrollment = sec.enrollment_message(
        challenge_id="c-1",
        nonce="n-1",
        expires_at=1700000000,
        user_id="u-1",
        role="host",
        public_key="PK",
        key_version=1,
        label="Studio PC",
    )
    assert enrollment == (
        '{"aud":"kanade","challenge_id":"c-1","expires_at":1700000000,"key_version":1,'
        '"label":"Studio PC","nonce":"n-1","public_key":"PK","role":"host",'
        '"type":"kanade.installation.enrollment","user_id":"u-1","v":1}'
    )
    assert sec.enrollment_message(
        challenge_id="c-1",
        nonce="n-1",
        expires_at=1700000000,
        user_id="u-1",
        role="host",
        public_key="PK",
        key_version=1,
        label="Studio PC",
    ) == enrollment

    device_login = sec.device_login_message(
        challenge_id="c-2",
        nonce="n-2",
        expires_at=1700000100,
        installation_id="i-1",
        user_id="u-1",
        role="client",
    )
    assert device_login == (
        '{"aud":"kanade","challenge_id":"c-2","expires_at":1700000100,"installation_id":"i-1",'
        '"nonce":"n-2","role":"client","type":"kanade.device.login","user_id":"u-1","v":1}'
    )

    decision = sec.decision_message(
        request_id="r-1",
        nonce="n-3",
        decision="approve",
        expires_at=1700000200,
        installation_id="i-1",
        host_id="h-1",
    )
    assert decision == (
        '{"aud":"kanade","decision":"approve","expires_at":1700000200,"host_id":"h-1",'
        '"installation_id":"i-1","nonce":"n-3","request_id":"r-1",'
        '"type":"kanade.pair.decision","v":1}'
    )


def test_canonical_messages_validate_inputs() -> None:
    with pytest.raises(ValueError):
        sec.enrollment_message(
            challenge_id="c",
            nonce="n",
            expires_at=0,
            user_id="u",
            role="admin",
            public_key="PK",
        )
    with pytest.raises(ValueError):
        sec.decision_message(
            request_id="r",
            nonce="n",
            decision="maybe",
            expires_at=0,
            installation_id="i",
        )


def test_message_bytes_are_utf8_of_canonical_string() -> None:
    assert sec.message_bytes("h茅llo") == "h茅llo".encode("utf-8")


def test_normalize_login_casefolds_and_strips() -> None:
    assert sec.normalize_login("  Alice@Example.COM ") == "alice@example.com"
    with pytest.raises(TypeError):
        sec.normalize_login(None)  # type: ignore[arg-type]


# --------------------------------------------------------------------------- #
# Database-backed tests
# --------------------------------------------------------------------------- #

pytestmark_db = pytest.mark.usefixtures("db")


# --------------------------------------------------------------------------- #
# API tests
# --------------------------------------------------------------------------- #


@pytest.fixture()
def api(db, client) -> TestClient:
    """The real application client (``kanade.main.app``) plus the test session.

    Identity behaviour is exercised through the shipped app so router mounting,
    the exception envelope and middleware all match production.  Throttle rows
    are created by the same request transaction now, so they are simply cleared
    around each test to keep rate-limit assertions independent.
    """
    db.commit()
    store.purge_throttles(db)
    db.commit()
    try:
        yield client
    finally:
        db.rollback()
        store.purge_throttles(db)
        db.commit()


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _make_user(db, login: str = "alice", password: str = "alice-password-123") -> store.User:
    user = store.create_user(db, login=login, password=password)
    db.commit()
    return user


def _enroll(db, client: TestClient, token: str, *, role: str = "host", label: str | None = None):
    public_key, private_key = sec.build_keypair()
    challenge = client.post(
        "/v1/installations/challenge",
        json={"role": role, "public_key": public_key, "label": label},
        headers=_bearer(token),
    )
    assert challenge.status_code == 200, challenge.text
    body = challenge.json()
    proof = sec.sign_message(private_key, body["canonical_message"].encode("utf-8"))
    created = client.post(
        "/v1/installations",
        json={"challenge_id": body["challenge_id"], "proof": proof},
        headers=_bearer(token),
    )
    return created, public_key, private_key


def _login(client: TestClient, login: str, password: str):
    return client.post("/v1/auth/login", json={"login": login, "password": password})


@pytestmark_db
def test_persistence_create_user_is_idempotent_on_login_norm(db) -> None:
    store.create_user(db, login="Alice", password="password-1234")
    db.commit()
    with pytest.raises(ValueError):
        store.create_user(db, login="aLiCe", password="password-1234")
    db.rollback()


@pytestmark_db
def test_persistence_create_user_rejects_bad_role(db) -> None:
    with pytest.raises(ValueError):
        store.create_user(db, login="bob", password="password-1234", role="root")


@pytestmark_db
def test_persistence_ids_are_uuid4_and_timestamps_are_ints(db) -> None:
    user = _make_user(db)
    assert uuid.UUID(user.id).version == 4
    assert isinstance(user.created_at, int)
    assert user.created_at == sec.utc_now_ts() or user.created_at <= sec.utc_now_ts()


@pytestmark_db
def test_persistence_tokens_are_stored_hashed(db) -> None:
    user = _make_user(db)
    issued = store.issue_tokens(db, user_id=user.id)
    db.commit()
    assert issued.access_token.startswith("kat_")
    assert issued.refresh_token.startswith("krt_")
    rows = db.execute(
        select(store.AccessToken).where(store.AccessToken.user_id == user.id)
    ).scalars().all()
    assert len(rows) == 1
    assert rows[0].token_hash == sec.token_hash(issued.access_token)
    assert issued.access_token not in rows[0].token_hash


@pytestmark_db
def test_persistence_resolve_access_token_has_no_presence_side_effect(db) -> None:
    """Passive token checks (WS reconnects) must not update last_seen_at."""
    user = _make_user(db)
    installation = store.create_installation(
        db,
        owner_id=user.id,
        role="client",
        public_key=sec.build_keypair()[0],
    )
    db.commit()
    issued = store.issue_tokens(db, user_id=user.id, installation_id=installation.id)
    db.commit()

    resolution = store.resolve_access_token(db, issued.access_token)
    assert resolution.ok is True
    assert resolution.installation is not None
    db.commit()
    assert installation.last_seen_at is None

    principal = auth_api.authenticate_device(db, issued.access_token)
    assert principal is not None
    assert principal.user.id == user.id
    assert principal.installation is not None
    assert principal.installation.id == installation.id
    db.commit()
    db.refresh(installation)
    assert installation.last_seen_at is None, "authenticate_device must not heartbeat"


@pytestmark_db
def test_persistence_mark_presence_is_explicit(db, monkeypatch) -> None:
    user = _make_user(db)
    installation = store.create_installation(
        db, owner_id=user.id, role="host", public_key=sec.build_keypair()[0]
    )
    db.commit()
    assert installation.last_seen_at is None
    observed_at = 1_700_000_000
    monkeypatch.setattr(sec, "utc_now_ts", lambda: observed_at)
    store.mark_presence(db, installation)
    db.commit()
    db.refresh(installation)
    assert installation.last_seen_at == observed_at


@pytestmark_db
def test_persistence_rotate_refresh_token_replay_revokes_family(db) -> None:
    user = _make_user(db)
    issued = store.issue_tokens(db, user_id=user.id)
    db.commit()

    rotated = store.rotate_refresh_token(db, issued.refresh_token)
    db.commit()
    assert rotated.family_id == issued.family_id
    assert rotated.refresh_token != issued.refresh_token

    with pytest.raises(store.RefreshError) as replay:
        store.rotate_refresh_token(db, issued.refresh_token)
    assert replay.value.code == "refresh_reused"
    db.commit()

    with pytest.raises(store.RefreshError) as after_replay:
        store.rotate_refresh_token(db, rotated.refresh_token)
    assert after_replay.value.code == "refresh_invalid"
    db.rollback()

    # both access tokens of the family died with it
    assert store.resolve_access_token(db, issued.access_token).ok is False
    assert store.resolve_access_token(db, rotated.access_token).ok is False


@pytestmark_db
def test_persistence_rotate_rejects_access_token_and_expiry(db) -> None:
    user = _make_user(db)
    issued = store.issue_tokens(db, user_id=user.id)
    db.commit()

    with pytest.raises(store.RefreshError) as wrong_type:
        store.rotate_refresh_token(db, issued.access_token)
    assert wrong_type.value.code == "token_type_mismatch"

    db.execute(
        update(store.RefreshSession)
        .where(store.RefreshSession.family_id == issued.family_id)
        .values(expires_at=sec.utc_now_ts() - 1)
    )
    db.commit()
    with pytest.raises(store.RefreshError) as expired:
        store.rotate_refresh_token(db, issued.refresh_token)
    assert expired.value.code == "refresh_expired"
    db.rollback()


@pytestmark_db
def test_persistence_challenge_is_single_use(db) -> None:
    user = _make_user(db)
    challenge = store.create_challenge(
        db,
        purpose=store.PURPOSE_DEVICE_LOGIN,
        user_id=user.id,
        role="host",
        installation_id=None,
    )
    db.commit()
    store.consume_challenge(db, challenge.id, purpose=store.PURPOSE_DEVICE_LOGIN)
    db.commit()
    with pytest.raises(store.ChallengeError) as reused:
        store.consume_challenge(db, challenge.id, purpose=store.PURPOSE_DEVICE_LOGIN)
    assert reused.value.code == "challenge_used"
    db.rollback()


@pytestmark_db
def test_persistence_challenge_expiry_and_user_binding(db) -> None:
    alice = _make_user(db, login="alice")
    bob = _make_user(db, login="bob")
    challenge = store.create_challenge(
        db,
        purpose=store.PURPOSE_ENROLLMENT,
        user_id=alice.id,
        role="host",
        public_key=sec.build_keypair()[0],
        ttl_seconds=60,
    )
    db.commit()
    with pytest.raises(store.ChallengeError) as foreign:
        store.consume_challenge(
            db, challenge.id, purpose=store.PURPOSE_ENROLLMENT, user_id=bob.id
        )
    assert foreign.value.code == "challenge_invalid"

    db.execute(
        update(store.InstallationChallenge)
        .where(store.InstallationChallenge.id == challenge.id)
        .values(expires_at=sec.utc_now_ts() - 1)
    )
    db.commit()
    with pytest.raises(store.ChallengeError) as expired:
        store.consume_challenge(
            db, challenge.id, purpose=store.PURPOSE_ENROLLMENT, user_id=alice.id
        )
    assert expired.value.code == "challenge_expired"
    db.rollback()


@pytestmark_db
def test_persistence_throttle_failure_locks_on_the_nth_failure(db) -> None:
    """The N-th *failure* locks immediately; the next attempt is refused first.

    Failure counters deliberately lock at ``>= max_attempts`` (unlike issuance
    budgets): otherwise an attacker would get an extra online guess per window
    before the limiter engaged.
    """
    store.purge_throttles(db)
    key = store.throttle_key("login", "victim")
    max_attempts = store.THROTTLE_POLICIES["login"][0]
    assert store.check_throttle(db, key) == 0
    for index in range(max_attempts - 1):
        assert store.register_throttle_failure(db, key, scope="login") == 0, index
    db.commit()
    assert store.check_throttle(db, key) == 0
    # the N-th failure locks
    assert store.register_throttle_failure(db, key, scope="login") > 0
    db.commit()
    assert store.check_throttle(db, key) > 0
    store.clear_throttle(db, key)
    db.commit()
    assert store.check_throttle(db, key) == 0


@pytestmark_db
def test_persistence_throttle_window_expiry_unlocks(db) -> None:
    store.purge_throttles(db)
    key = store.throttle_key("login_ip", "203.0.113.9")
    max_attempts, _window, lock_seconds = store.THROTTLE_POLICIES["login_ip"]
    now = sec.utc_now_ts()
    for _ in range(max_attempts):
        store.register_throttle_failure(db, key, scope="login_ip", now=now)
    db.commit()
    assert store.check_throttle(db, key, now=now) == lock_seconds
    # after the lock finishes the account may try again...
    assert store.check_throttle(db, key, now=now + lock_seconds + 1) == 0
    # ...and the next failure starts a fresh window rather than re-locking immediately
    assert store.register_throttle_failure(db, key, scope="login_ip", now=now + lock_seconds + 1) == 0
    db.commit()
    assert store.check_throttle(db, key, now=now + lock_seconds + 1) == 0


@pytestmark_db
def test_persistence_throttle_window_expiry_unlocks(db) -> None:
    store.purge_throttles(db)
    key = store.throttle_key("login_ip", "203.0.113.9")
    max_attempts, _window, lock_seconds = store.THROTTLE_POLICIES["login_ip"]
    now = sec.utc_now_ts()
    for _ in range(max_attempts + 1):
        store.register_throttle_failure(db, key, scope="login_ip", now=now)
    db.commit()
    assert store.check_throttle(db, key, now=now) == lock_seconds
    # after the lock finishes the account may try again...
    assert store.check_throttle(db, key, now=now + lock_seconds + 1) == 0
    # ...and the next failure starts a fresh window rather than re-locking immediately
    assert store.register_throttle_failure(db, key, scope="login_ip", now=now + lock_seconds + 1) == 0
    db.commit()
    assert store.check_throttle(db, key, now=now + lock_seconds + 1) == 0


@pytestmark_db
def test_persistence_throttle_upsert_is_repeatable_without_duplicate_rows(db) -> None:
    """The atomic upsert must not raise on repeated writes (INSERT .. ON CONFLICT)."""
    store.purge_throttles(db)
    key = store.throttle_key("login", "repeat")
    now = sec.utc_now_ts()
    for _ in range(12):
        store.register_throttle_failure(db, key, scope="login", now=now)
    db.commit()
    rows = db.execute(select(store.AuthThrottle).where(store.AuthThrottle.key == key)).scalars().all()
    assert len(rows) == 1
    assert rows[0].attempt_count == 12
    assert rows[0].locked_until is not None


@pytestmark_db
def test_persistence_throttle_commit_is_what_persists_the_increment(db) -> None:
    """The counter lives in the caller's transaction; commit makes it durable.

    Every API refusal path commits before raising (see ``_throttle_or_429``), so
    the increment is persisted there rather than by a hidden second session.
    """
    store.purge_throttles(db)
    db.commit()
    key = store.throttle_key("login", "rollback-user")
    max_attempts = store.THROTTLE_POLICIES["login"][0]

    for _ in range(max_attempts):
        store.register_throttle_failure(db, key, scope="login")
    db.rollback()
    # Nothing committed yet -> nothing counted (this is why handlers commit).
    assert store.check_throttle(db, key) == 0

    for _ in range(max_attempts):
        store.register_throttle_failure(db, key, scope="login")
    db.commit()
    assert store.check_throttle(db, key) > 0
    store.purge_throttles(db)
    db.commit()


@pytestmark_db
def test_api_login_lockout_persists_across_failed_requests(api: TestClient, db) -> None:
    _make_user(db, login="alice", password="alice-password-123")
    limit = store.THROTTLE_POLICIES["login"][0]
    for _ in range(limit):
        assert _login(api, "alice", "wrong-password").status_code == 401
    # The refusal path committed, so the lockout is visible to a later request.
    assert _login(api, "alice", "alice-password-123").status_code == 429


@pytestmark_db
def test_persistence_issuance_allows_exactly_max_then_refuses(db) -> None:
    """``max_attempts`` issuances succeed; the next one is over budget."""
    store.purge_throttles(db)
    key = store.throttle_key("device_login_issue", "some-installation")
    max_attempts, _window, _lock = store.THROTTLE_POLICIES["device_login_issue"]
    now = sec.utc_now_ts()
    for index in range(max_attempts):
        assert store.register_issuance(db, key, scope="device_login_issue", now=now) == 0, index
    db.commit()
    overshoot = store.register_issuance(db, key, scope="device_login_issue", now=now)
    assert overshoot > 0
    db.commit()
    rows = db.execute(select(store.AuthThrottle).where(store.AuthThrottle.key == key)).scalars().all()
    assert len(rows) == 1
    assert rows[0].attempt_count == max_attempts + 1
    store.purge_throttles(db)
    db.commit()
    store.purge_throttles(db)


@pytestmark_db
def test_persistence_revoke_installation_kills_its_tokens(db) -> None:
    user = _make_user(db)
    installation = store.create_installation(
        db, owner_id=user.id, role="host", public_key=sec.build_keypair()[0]
    )
    db.commit()
    issued = store.issue_tokens(db, user_id=user.id, installation_id=installation.id)
    db.commit()

    store.revoke_installation(db, installation)
    db.commit()
    assert store.resolve_access_token(db, issued.access_token).code == "installation_revoked"
    with pytest.raises(store.RefreshError) as revoked:
        store.rotate_refresh_token(db, issued.refresh_token)
    assert revoked.value.code == "installation_revoked"
    db.rollback()


# --------------------------------------------------------------------------- #
# API behaviour
# --------------------------------------------------------------------------- #


@pytestmark_db
def test_api_login_success_returns_access_and_refresh(api: TestClient, db) -> None:
    _make_user(db, login="alice", password="alice-password-123")
    response = _login(api, "alice", "alice-password-123")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["token_type"] == "Bearer"
    assert body["access_token"].startswith("kat_")
    assert body["refresh_token"].startswith("krt_")
    assert body["access_expires_at"] - sec.utc_now_ts() <= sec.ACCESS_TOKEN_TTL_SECONDS
    assert body["user"]["login"] == "alice"
    assert body["installation"] is None


@pytestmark_db
def test_api_login_is_case_insensitive_on_login(api: TestClient, db) -> None:
    _make_user(db, login="Alice", password="alice-password-123")
    assert _login(api, "  ALICE ", "alice-password-123").status_code == 200


@pytestmark_db
def test_api_login_wrong_password_and_unknown_user_are_indistinguishable(
    api: TestClient, db
) -> None:
    _make_user(db, login="alice", password="alice-password-123")
    wrong = _login(api, "alice", "not-the-password")
    unknown = _login(api, "nobody", "not-the-password")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()
    assert wrong.json()["detail"]["code"] == "invalid_credentials"
    assert wrong.headers["www-authenticate"].startswith("Bearer")


@pytestmark_db
def test_api_login_disabled_user_is_403(api: TestClient, db) -> None:
    user = _make_user(db, login="alice", password="alice-password-123")
    store.set_user_disabled(db, user, True)
    db.commit()
    response = _login(api, "alice", "alice-password-123")
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "user_disabled"


@pytestmark_db
def test_api_login_is_throttled(api: TestClient, db) -> None:
    _make_user(db, login="alice", password="alice-password-123")
    limit = store.THROTTLE_POLICIES["login"][0]
    for _ in range(limit):
        assert _login(api, "alice", "wrong-password").status_code == 401
    blocked = _login(api, "alice", "alice-password-123")
    assert blocked.status_code == 429
    assert blocked.json()["detail"]["code"] == "too_many_attempts"
    assert int(blocked.headers["retry-after"]) > 0


@pytestmark_db
def test_api_refresh_rotates_and_replay_kills_family(api: TestClient, db) -> None:
    _make_user(db, login="alice", password="alice-password-123")
    first = _login(api, "alice", "alice-password-123").json()

    second_response = api.post("/v1/auth/refresh", json={"refresh_token": first["refresh_token"]})
    assert second_response.status_code == 200, second_response.text
    second = second_response.json()
    assert second["refresh_token"] != first["refresh_token"]
    assert second["family_id"] == first["family_id"]

    replay = api.post("/v1/auth/refresh", json={"refresh_token": first["refresh_token"]})
    assert replay.status_code == 401
    assert replay.json()["detail"]["code"] == "refresh_reused"

    after = api.post("/v1/auth/refresh", json={"refresh_token": second["refresh_token"]})
    assert after.status_code == 401
    assert after.json()["detail"]["code"] == "refresh_invalid"

    # the whole family is gone, including the newest access token
    assert api.get("/v1/auth/me", headers=_bearer(second["access_token"])).status_code == 401


@pytestmark_db
def test_api_refresh_token_is_not_a_bearer_credential(api: TestClient, db) -> None:
    _make_user(db, login="alice", password="alice-password-123")
    tokens = _login(api, "alice", "alice-password-123").json()
    response = api.get("/v1/auth/me", headers=_bearer(tokens["refresh_token"]))
    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "token_type_mismatch"


@pytestmark_db
def test_api_access_token_is_not_a_refresh_credential(api: TestClient, db) -> None:
    _make_user(db, login="alice", password="alice-password-123")
    tokens = _login(api, "alice", "alice-password-123").json()
    response = api.post("/v1/auth/refresh", json={"refresh_token": tokens["access_token"]})
    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "token_type_mismatch"


@pytestmark_db
def test_api_me_requires_bearer(api: TestClient, db) -> None:
    _make_user(db, login="alice", password="alice-password-123")
    assert api.get("/v1/auth/me").status_code == 401
    tokens = _login(api, "alice", "alice-password-123").json()
    me = api.get("/v1/auth/me", headers=_bearer(tokens["access_token"]))
    assert me.status_code == 200, me.text
    assert me.json()["user"]["login"] == "alice"
    assert me.json()["token"]["family_id"] == tokens["family_id"]


@pytestmark_db
def test_api_logout_revokes_family_and_is_idempotent(api: TestClient, db) -> None:
    _make_user(db, login="alice", password="alice-password-123")
    tokens = _login(api, "alice", "alice-password-123").json()

    first = api.post("/v1/auth/logout", json={"refresh_token": tokens["refresh_token"]})
    assert first.status_code == 204
    assert api.get("/v1/auth/me", headers=_bearer(tokens["access_token"])).status_code == 401
    refresh_after = api.post("/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert refresh_after.status_code == 401

    # second logout with the same (now revoked) token is still a no-op success
    assert api.post("/v1/auth/logout", json={"refresh_token": tokens["refresh_token"]}).status_code == 204


@pytestmark_db
def test_api_logout_cannot_revoke_another_users_family(api: TestClient, db) -> None:
    _make_user(db, login="alice", password="alice-password-123")
    _make_user(db, login="bob", password="bob-password-1234")
    alice = _login(api, "alice", "alice-password-123").json()
    bob = _login(api, "bob", "bob-password-1234").json()

    # Bob presents Alice's refresh token while authenticating as himself: the
    # call is accepted as a no-op but must not end Alice's session.
    response = api.post(
        "/v1/auth/logout",
        json={"refresh_token": alice["refresh_token"], "all_families": True},
        headers=_bearer(bob["access_token"]),
    )
    assert response.status_code == 204
    assert api.get("/v1/auth/me", headers=_bearer(alice["access_token"])).status_code == 200
    assert (
        api.post("/v1/auth/refresh", json={"refresh_token": alice["refresh_token"]}).status_code
        == 200
    )

    # ...while Bob's own family was revoked by all_families.
    assert api.get("/v1/auth/me", headers=_bearer(bob["access_token"])).status_code == 401


@pytestmark_db
def test_api_enrollment_happy_path_returns_device_tokens(api: TestClient, db) -> None:
    _make_user(db, login="alice", password="alice-password-123")
    tokens = _login(api, "alice", "alice-password-123").json()

    created, public_key, _private_key = _enroll(
        db, api, tokens["access_token"], role="host", label="Studio PC"
    )
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["created"] is True
    assert body["installation"]["role"] == "host"
    assert body["installation"]["public_key"] == public_key
    assert body["installation"]["label"] == "Studio PC"
    assert body["installation"]["revoked_at"] is None
    assert body["tokens"]["access_token"].startswith("kat_")
    assert body["tokens"]["installation"]["id"] == body["installation"]["id"]


@pytestmark_db
def test_api_enrollment_rejects_bad_proof(api: TestClient, db) -> None:
    _make_user(db, login="alice", password="alice-password-123")
    tokens = _login(api, "alice", "alice-password-123").json()
    public_key, _private_key = sec.build_keypair()
    challenge = api.post(
        "/v1/installations/challenge",
        json={"role": "host", "public_key": public_key},
        headers=_bearer(tokens["access_token"]),
    ).json()
    _wrong_public, wrong_private = sec.build_keypair()
    forged = sec.sign_message(wrong_private, challenge["canonical_message"].encode("utf-8"))

    response = api.post(
        "/v1/installations",
        json={"challenge_id": challenge["challenge_id"], "proof": forged},
        headers=_bearer(tokens["access_token"]),
    )
    assert response.status_code == 400
    assert response.json()["detail"]["code"] == "proof_invalid"
    assert store.list_installations(db, tokens["user"]["id"]) == []


@pytest.mark.parametrize(
    "public_key",
    ["", "not-base64", sec.b64encode(b"short"), "A" * 44],
)
@pytestmark_db
def test_api_enrollment_rejects_malformed_public_key(
    api: TestClient, db, public_key: str
) -> None:
    _make_user(db, login="alice", password="alice-password-123")
    tokens = _login(api, "alice", "alice-password-123").json()
    response = api.post(
        "/v1/installations/challenge",
        json={"role": "host", "public_key": public_key},
        headers=_bearer(tokens["access_token"]),
    )
    assert response.status_code == 422
    assert response.json()["detail"]["code"] == "invalid_public_key"


@pytestmark_db
def test_api_enrollment_rejects_role_mismatch_for_existing_key(api: TestClient, db) -> None:
    _make_user(db, login="alice", password="alice-password-123")
    tokens = _login(api, "alice", "alice-password-123").json()
    created, public_key, _private_key = _enroll(db, api, tokens["access_token"], role="host")
    assert created.status_code == 201
    second = api.post(
        "/v1/installations/challenge",
        json={"role": "client", "public_key": public_key},
        headers=_bearer(tokens["access_token"]),
    )
    assert second.status_code == 409
    assert second.json()["detail"]["code"] == "installation_role_conflict"


@pytestmark_db
def test_api_enrollment_replay_is_idempotent_and_does_not_mint_second_installation(
    api: TestClient, db
) -> None:
    _make_user(db, login="alice", password="alice-password-123")
    tokens = _login(api, "alice", "alice-password-123").json()

    public_key, private_key = sec.build_keypair()
    challenge = api.post(
        "/v1/installations/challenge",
        json={"role": "client", "public_key": public_key, "label": "Laptop"},
        headers=_bearer(tokens["access_token"]),
    ).json()
    proof = sec.sign_message(private_key, challenge["canonical_message"].encode("utf-8"))
    payload = {"challenge_id": challenge["challenge_id"], "proof": proof}

    first = api.post("/v1/installations", json=payload, headers=_bearer(tokens["access_token"]))
    assert first.status_code == 201

    # Re-posting the *same* challenge is a replay: single use, so it must fail.
    replay = api.post("/v1/installations", json=payload, headers=_bearer(tokens["access_token"]))
    assert replay.status_code == 400
    assert replay.json()["detail"]["code"] == "challenge_used"

    # A brand new challenge for the same active key is idempotent, not a 2nd row.
    challenge2 = api.post(
        "/v1/installations/challenge",
        json={"role": "client", "public_key": public_key, "label": "Laptop"},
        headers=_bearer(tokens["access_token"]),
    ).json()
    proof2 = sec.sign_message(private_key, challenge2["canonical_message"].encode("utf-8"))
    second = api.post(
        "/v1/installations",
        json={"challenge_id": challenge2["challenge_id"], "proof": proof2},
        headers=_bearer(tokens["access_token"]),
    )
    assert second.status_code == 200, second.text
    assert second.json()["created"] is False
    assert second.json()["tokens"] is None
    assert second.json()["installation"]["id"] == first.json()["installation"]["id"]
    assert len(store.list_installations(db, tokens["user"]["id"])) == 1


@pytestmark_db
def test_api_enrollment_alternate_key_spellings_do_not_create_second_installation(
    api: TestClient, db
) -> None:
    """A URL-safe / unpadded / spaced spelling of the same key is the same device.

    Without canonicalisation each spelling would slip past the
    ``(owner_id, public_key)`` unique index and register a duplicate
    installation for one Ed25519 key.
    """
    _make_user(db, login="alice", password="alice-password-123")
    tokens = _login(api, "alice", "alice-password-123").json()

    public_key, private_key = sec.build_keypair()
    # Enroll the specific key first, signing the canonical challenge string.
    first_challenge = api.post(
        "/v1/installations/challenge",
        json={"role": "host", "public_key": public_key},
        headers=_bearer(tokens["access_token"]),
    ).json()
    first_proof = sec.sign_message(
        private_key, first_challenge["canonical_message"].encode("utf-8")
    )
    created = api.post(
        "/v1/installations",
        json={"challenge_id": first_challenge["challenge_id"], "proof": first_proof},
        headers=_bearer(tokens["access_token"]),
    )
    assert created.status_code == 201, created.text
    first_id = created.json()["installation"]["id"]

    spellings = sorted(sec.public_key_spellings(public_key))
    assert len(spellings) > 1
    for index, spelling in enumerate(spellings):
        challenge = api.post(
            "/v1/installations/challenge",
            json={"role": "host", "public_key": spelling},
            headers=_bearer(tokens["access_token"]),
        )
        assert challenge.status_code == 200, (spelling, challenge.text)
        body = challenge.json()
        # the challenge echoes the canonical spelling, and signs that exact string
        assert body["public_key"] == public_key
        proof = sec.sign_message(private_key, body["canonical_message"].encode("utf-8"))
        enrolled = api.post(
            "/v1/installations",
            json={"challenge_id": body["challenge_id"], "proof": proof},
            headers=_bearer(tokens["access_token"]),
        )
        assert enrolled.status_code == 200, (spelling, enrolled.text)
        assert enrolled.json()["created"] is False
        assert enrolled.json()["installation"]["id"] == first_id
        assert enrolled.json()["installation"]["public_key"] == public_key
        assert len(store.list_installations(db, tokens["user"]["id"])) == 1, index

        # and the alternate spelling finds the same active row
        found = store.find_active_installation(db, tokens["user"]["id"], spelling)
        assert found is not None and found.id == first_id


@pytestmark_db
def test_persistence_create_installation_stores_canonical_key(db) -> None:
    user = _make_user(db)
    public_key, _private = sec.build_keypair()
    padded = public_key
    unpadded = public_key.rstrip("=")
    installation = store.create_installation(
        db, owner_id=user.id, role="host", public_key=unpadded
    )
    db.commit()
    assert installation.public_key == padded
    stored = db.execute(
        select(store.Installation).where(store.Installation.id == installation.id)
    ).scalar_one()
    assert stored.public_key == padded


@pytestmark_db
def test_api_enrollment_challenge_requires_authentication(api: TestClient, db) -> None:
    response = api.post(
        "/v1/installations/challenge",
        json={"role": "host", "public_key": sec.build_keypair()[0]},
    )
    assert response.status_code == 401


@pytestmark_db
def test_api_installations_are_isolated_per_owner(api: TestClient, db) -> None:
    _make_user(db, login="alice", password="alice-password-123")
    _make_user(db, login="bob", password="bob-password-1234")
    alice = _login(api, "alice", "alice-password-123").json()
    bob = _login(api, "bob", "bob-password-1234").json()

    created, _public, _private = _enroll(db, api, alice["access_token"], role="host")
    alice_installation_id = created.json()["installation"]["id"]

    # Bob cannot read, list or delete Alice's installation
    assert (
        api.get(
            f"/v1/installations/{alice_installation_id}", headers=_bearer(bob["access_token"])
        ).status_code
        == 404
    )
    assert api.delete(
        f"/v1/installations/{alice_installation_id}", headers=_bearer(bob["access_token"])
    ).status_code == 404
    bob_list = api.get("/v1/installations", headers=_bearer(bob["access_token"])).json()
    assert bob_list["installations"] == []

    # Alice can
    alice_list = api.get("/v1/installations", headers=_bearer(alice["access_token"])).json()
    assert [row["id"] for row in alice_list["installations"]] == [alice_installation_id]


@pytestmark_db
def test_api_delete_installation_revokes_device_tokens(api: TestClient, db) -> None:
    _make_user(db, login="alice", password="alice-password-123")
    tokens = _login(api, "alice", "alice-password-123").json()
    created, _public, _private = _enroll(db, api, tokens["access_token"], role="client")
    installation_id = created.json()["installation"]["id"]
    device_access = created.json()["tokens"]["access_token"]

    assert api.get("/v1/auth/me", headers=_bearer(device_access)).status_code == 200
    assert (
        api.delete(f"/v1/installations/{installation_id}", headers=_bearer(tokens["access_token"])).status_code
        == 204
    )
    assert api.get("/v1/auth/me", headers=_bearer(device_access)).status_code == 401

    # the user access token is untouched: revocation is scoped to the installation
    assert api.get("/v1/auth/me", headers=_bearer(tokens["access_token"])).status_code == 200
    # and the revoked installation can no longer obtain device tokens
    challenge = api.post("/v1/auth/device-challenge", json={"installation_id": installation_id})
    assert challenge.status_code == 404


@pytestmark_db
def test_api_device_login_roundtrip(api: TestClient, db) -> None:
    _make_user(db, login="alice", password="alice-password-123")
    tokens = _login(api, "alice", "alice-password-123").json()
    created, _public, private_key = _enroll(db, api, tokens["access_token"], role="host")
    installation_id = created.json()["installation"]["id"]

    challenge = api.post("/v1/auth/device-challenge", json={"installation_id": installation_id})
    assert challenge.status_code == 200, challenge.text
    body = challenge.json()
    assert body["purpose"] == "device_login"

    proof = sec.sign_message(private_key, body["canonical_message"].encode("utf-8"))
    redeemed = api.post(
        "/v1/auth/device-token",
        json={"challenge_id": body["challenge_id"], "proof": proof},
    )
    assert redeemed.status_code == 200, redeemed.text
    device_tokens = redeemed.json()
    assert device_tokens["installation"]["id"] == installation_id
    assert device_tokens["user"]["login"] == "alice"

    # device-login challenges are single use
    replay = api.post(
        "/v1/auth/device-token",
        json={"challenge_id": body["challenge_id"], "proof": proof},
    )
    assert replay.status_code == 400
    assert replay.json()["detail"]["code"] == "challenge_used"


@pytestmark_db
def test_api_device_login_rejects_forged_proof(api: TestClient, db) -> None:
    _make_user(db, login="alice", password="alice-password-123")
    tokens = _login(api, "alice", "alice-password-123").json()
    created, _public, _private = _enroll(db, api, tokens["access_token"], role="host")
    installation_id = created.json()["installation"]["id"]

    body = api.post("/v1/auth/device-challenge", json={"installation_id": installation_id}).json()
    _other_public, other_private = sec.build_keypair()
    forged = sec.sign_message(other_private, body["canonical_message"].encode("utf-8"))
    response = api.post(
        "/v1/auth/device-token",
        json={"challenge_id": body["challenge_id"], "proof": forged},
    )
    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "proof_invalid"


@pytestmark_db
def test_api_device_challenge_hides_unknown_installation(api: TestClient, db) -> None:
    response = api.post("/v1/auth/device-challenge", json={"installation_id": sec.new_id()})
    assert response.status_code == 404
    assert response.json()["detail"]["code"] == "installation_not_found"


@pytestmark_db
def test_api_device_challenge_issuance_is_bounded_for_unknown_ids(api: TestClient, db) -> None:
    """Unknown IDs must consume the per-source issuance budget, not bypass it.

    The budget is pre-filled to one below its limit so the test stays fast; the
    next two requests prove that unknown IDs are charged (404 then 429).
    """
    limit = store.THROTTLE_POLICIES["device_login_issue_ip"][0]
    ip_key = store.throttle_key("device_login_issue_ip", "testclient")
    now = sec.utc_now_ts()
    for _ in range(limit - 1):
        store.register_issuance(db, ip_key, scope="device_login_issue_ip", now=now)
    db.commit()

    allowed = api.post("/v1/auth/device-challenge", json={"installation_id": sec.new_id()})
    assert allowed.status_code == 404  # charged and looked up

    blocked = api.post("/v1/auth/device-challenge", json={"installation_id": sec.new_id()})
    assert blocked.status_code == 429
    assert blocked.json()["detail"]["code"] == "too_many_requests"


@pytestmark_db
def test_api_device_challenge_issuance_is_bounded_for_known_ids(api: TestClient, db) -> None:
    _make_user(db, login="alice", password="alice-password-123")
    tokens = _login(api, "alice", "alice-password-123").json()
    created, _public, _private = _enroll(db, api, tokens["access_token"], role="host")
    installation_id = created.json()["installation"]["id"]

    limit = store.THROTTLE_POLICIES["device_login_issue"][0]
    key = store.throttle_key("device_login_issue", installation_id)
    now = sec.utc_now_ts()
    for _ in range(limit - 1):
        store.register_issuance(db, key, scope="device_login_issue", now=now)
    db.commit()

    allowed = api.post("/v1/auth/device-challenge", json={"installation_id": installation_id})
    assert allowed.status_code == 200  # exactly at the limit
    blocked = api.post("/v1/auth/device-challenge", json={"installation_id": installation_id})
    assert blocked.status_code == 429


@pytestmark_db
def test_api_current_device_dependency_requires_device_token(db) -> None:
    user = _make_user(db)
    user_tokens = store.issue_tokens(db, user_id=user.id)
    db.commit()

    assert auth_api.authenticate_device(db, user_tokens.access_token) is None
    assert auth_api.authenticate_device(db, None) is None
    assert auth_api.authenticate_device(db, "kat_not-a-real-token") is None
    assert auth_api.authenticate_device(db, user_tokens.refresh_token) is None

    installation = store.create_installation(
        db, owner_id=user.id, role="client", public_key=sec.build_keypair()[0]
    )
    db.commit()
    device_tokens = store.issue_tokens(db, user_id=user.id, installation_id=installation.id)
    db.commit()
    principal = auth_api.authenticate_device(db, device_tokens.access_token)
    assert principal is not None
    assert principal.user.id == user.id
    assert principal.installation is not None
    assert principal.installation.id == installation.id


@pytestmark_db
def test_api_expired_access_token_is_rejected(api: TestClient, db) -> None:
    _make_user(db, login="alice", password="alice-password-123")
    tokens = _login(api, "alice", "alice-password-123").json()
    db.execute(
        update(store.AccessToken)
        .where(store.AccessToken.user_id == tokens["user"]["id"])
        .values(expires_at=sec.utc_now_ts() - 1)
    )
    db.commit()
    response = api.get("/v1/auth/me", headers=_bearer(tokens["access_token"]))
    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "token_expired"


@pytestmark_db
def test_api_revoked_installation_token_is_rejected(api: TestClient, db) -> None:
    _make_user(db, login="alice", password="alice-password-123")
    tokens = _login(api, "alice", "alice-password-123").json()
    created, _public, _private = _enroll(db, api, tokens["access_token"], role="host")
    device_access = created.json()["tokens"]["access_token"]

    installation = store.get_installation(db, created.json()["installation"]["id"])
    assert installation is not None
    store.revoke_installation(db, installation)
    db.commit()

    response = api.get("/v1/auth/me", headers=_bearer(device_access))
    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "installation_revoked"


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


@pytestmark_db
def test_cli_creates_user_with_password_from_stdin(db, monkeypatch, capsys) -> None:
    from kanade import cli

    written: dict[str, object] = {}

    class _SessionSpy:
        def __enter__(self):
            return db

        def __exit__(self, exc_type, exc, tb):
            if exc_type is None:
                db.commit()
            else:
                db.rollback()
            return False

    monkeypatch.setattr(cli, "session_scope", lambda: _SessionSpy())
    monkeypatch.setattr("sys.stdin", _FakeStdin("invited-password-123\n"))

    exit_code = cli.main(["user", "create", "--login", "carol", "--password-stdin"])
    assert exit_code == 0, capsys.readouterr().err
    user = store.get_user_by_login(db, "carol")
    assert user is not None
    assert sec.verify_password(user.password_hash, "invited-password-123")
    written["login"] = user.login
    assert written["login"] == "carol"


@pytestmark_db
def test_cli_rejects_short_password(db, monkeypatch, capsys) -> None:
    from kanade import cli

    class _SessionSpy:
        def __enter__(self):
            return db

        def __exit__(self, exc_type, exc, tb):
            db.rollback()
            return False

    monkeypatch.setattr(cli, "session_scope", lambda: _SessionSpy())
    monkeypatch.setattr("sys.stdin", _FakeStdin("short\n"))
    exit_code = cli.main(["user", "create", "--login", "dave", "--password-stdin"])
    assert exit_code == 1
    assert "at least" in capsys.readouterr().err


@pytestmark_db
def test_cli_passwd_rotates_hash_and_revokes_tokens(db, monkeypatch, capsys) -> None:
    from kanade import cli

    user = _make_user(db, login="erin", password="old-password-1234")
    issued = store.issue_tokens(db, user_id=user.id)
    db.commit()
    old_hash = user.password_hash

    class _SessionSpy:
        def __enter__(self):
            return db

        def __exit__(self, exc_type, exc, tb):
            db.commit()
            return False

    monkeypatch.setattr(cli, "session_scope", lambda: _SessionSpy())
    monkeypatch.setattr("sys.stdin", _FakeStdin("brand-new-password-123\n"))

    assert cli.main(["user", "passwd", "--login", "erin", "--password-stdin"]) == 0
    db.refresh(user)
    assert user.password_hash != old_hash
    assert sec.verify_password(user.password_hash, "brand-new-password-123")
    assert store.resolve_access_token(db, issued.access_token).ok is False


@pytestmark_db
def test_cli_disable_and_enable_user(db, monkeypatch) -> None:
    from kanade import cli

    user = _make_user(db, login="frank", password="frank-password-123")

    class _SessionSpy:
        def __enter__(self):
            return db

        def __exit__(self, exc_type, exc, tb):
            db.commit()
            return False

    monkeypatch.setattr(cli, "session_scope", lambda: _SessionSpy())
    assert cli.main(["user", "disable", "--login", "frank"]) == 0
    db.refresh(user)
    assert user.disabled_at is not None
    assert cli.main(["user", "enable", "--login", "frank"]) == 0
    db.refresh(user)
    assert user.disabled_at is None


@pytestmark_db
def test_cli_installation_revoke_checks_ownership(db, monkeypatch, capsys) -> None:
    from kanade import cli

    alice = _make_user(db, login="alice", password="alice-password-123")
    _bob = _make_user(db, login="bob", password="bob-password-1234")
    installation = store.create_installation(
        db, owner_id=alice.id, role="host", public_key=sec.build_keypair()[0]
    )
    db.commit()

    class _SessionSpy:
        def __enter__(self):
            return db

        def __exit__(self, exc_type, exc, tb):
            db.rollback()
            return False

    monkeypatch.setattr(cli, "session_scope", lambda: _SessionSpy())
    assert cli.main(["installation", "revoke", installation.id, "--login", "bob"]) == 1
    assert "does not belong" in capsys.readouterr().err
    db.refresh(installation)
    assert installation.revoked_at is None


@pytestmark_db
def test_cli_never_accepts_password_on_argv() -> None:
    from kanade import cli

    parser = cli.build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["user", "create", "--login", "x", "--password", "leaky-password"])


def test_cli_help_does_not_require_a_database() -> None:
    from kanade import cli

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["--help"])
    assert excinfo.value.code == 0


class _FakeStdin:
    def __init__(self, payload: str) -> None:
        self._payload = payload

    def readline(self) -> str:
        return self._payload
