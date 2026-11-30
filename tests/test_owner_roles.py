"""Owner promotion/transfer safeguards on disposable PostgreSQL."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session
from pathlib import Path

from kanade.persistence import identity as store
from kanade.persistence import sessions as session_store
from kanade.security import identity as sec


def _count(db, role: str, *, active_only: bool = False) -> int:
    query = select(func.count()).select_from(store.User).where(store.User.role == role)
    if active_only:
        query = query.where(store.User.disabled_at.is_(None))
    return int(db.execute(query).scalar_one())


def test_role_allowlist_exposes_owner_without_widening_installation_roles() -> None:
    assert store.ROLE_OWNER == "owner"
    assert store.USER_ROLES == (store.ROLE_USER, store.ROLE_ADMIN, store.ROLE_OWNER)
    assert sec.INSTALLATION_ROLES == ("host", "client")


@pytest.mark.parametrize("logins", [("only-admin",), ("admin-one", "admin-two")])
def test_0004_migration_preserves_legacy_admins_without_auto_election(db, logins) -> None:
    config = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    command.downgrade(config, "0003_session_activations")

    legacy_users = [
        store.create_user(
            db,
            login=login,
            password="legacy-admin-password",
            role=store.ROLE_ADMIN,
        )
        for login in logins
    ]
    db.commit()

    command.upgrade(config, "head")
    db.expire_all()
    assert [db.get(store.User, user.id).role for user in legacy_users] == [
        store.ROLE_ADMIN for _ in legacy_users
    ]
    assert [db.get(store.User, user.id).id for user in legacy_users] == [
        user.id for user in legacy_users
    ]
    assert _count(db, store.ROLE_OWNER) == 0


def test_single_legacy_admin_requires_explicit_owner_claim(db) -> None:
    legacy = store.create_user(
        db, login="sole-legacy", password="legacy-admin-password", role=store.ROLE_ADMIN
    )
    db.commit()

    assert _count(db, store.ROLE_ADMIN) == 1
    assert _count(db, store.ROLE_OWNER) == 0

    claimed = store.claim_owner(db, legacy)
    db.commit()
    assert claimed.role == store.ROLE_OWNER
    assert _count(db, store.ROLE_OWNER, active_only=True) == 1


def test_ambiguous_legacy_admins_are_never_auto_elected(db) -> None:
    one = store.create_user(
        db, login="legacy-one", password="legacy-password-1", role=store.ROLE_ADMIN
    )
    two = store.create_user(
        db, login="legacy-two", password="legacy-password-2", role=store.ROLE_ADMIN
    )
    db.commit()

    assert _count(db, store.ROLE_ADMIN) == 2
    assert _count(db, store.ROLE_OWNER) == 0

    # A trusted local operator explicitly selecting one login resolves the
    # ambiguity; no migration/initializer picks a winner on its own.
    claimed = store.claim_owner(db, two)
    db.commit()
    assert claimed.id == two.id
    assert db.get(store.User, one.id).role == store.ROLE_ADMIN
    assert db.get(store.User, two.id).role == store.ROLE_OWNER
    assert _count(db, store.ROLE_OWNER) == 1


def test_owner_claim_revokes_target_web_and_bearer_sessions(db) -> None:
    admin = store.create_user(
        db, login="claim-admin", password="admin-password-1", role=store.ROLE_ADMIN
    )
    issued = store.issue_tokens(db, user_id=admin.id)
    web_session, _cookie = session_store.issue_admin_web_session(db, user_id=admin.id)
    db.commit()

    store.claim_owner(db, admin)
    db.commit()

    assert store.resolve_access_token(db, issued.access_token).code == "token_invalid"
    db.refresh(web_session)
    assert web_session.revoked_at is not None
    assert admin.role == store.ROLE_OWNER


def test_claim_requires_active_admin_and_transfer_is_explicit_and_atomic(db) -> None:
    owner = store.create_user(
        db, login="incumbent-owner", password="owner-password-1", role=store.ROLE_OWNER
    )
    target = store.create_user(
        db, login="next-owner", password="next-password-1", role=store.ROLE_ADMIN
    )
    disabled = store.create_user(
        db, login="disabled-admin", password="disabled-password-1", role=store.ROLE_ADMIN
    )
    store.set_user_disabled(db, disabled, True)
    db.commit()

    with pytest.raises(store.RoleError, match="already exists"):
        store.claim_owner(db, target)
    with pytest.raises(store.RoleError, match="active admin"):
        store.claim_owner(db, disabled, transfer=True)
    db.rollback()
    assert owner.role == store.ROLE_OWNER
    assert target.role == store.ROLE_ADMIN

    store.claim_owner(db, target, transfer=True)
    db.commit()
    assert owner.role == store.ROLE_ADMIN
    assert target.role == store.ROLE_OWNER
    assert _count(db, store.ROLE_OWNER) == 1


def test_last_active_owner_cannot_be_disabled_or_demoted(db) -> None:
    owner = store.create_user(
        db, login="only-owner", password="owner-password-1", role=store.ROLE_OWNER
    )
    db.commit()

    with pytest.raises(store.RoleError) as disabled:
        store.set_user_disabled(db, owner, True)
    assert disabled.value.code == "last_owner"
    db.rollback()

    with pytest.raises(store.RoleError) as demoted:
        store.set_user_role(db, owner, store.ROLE_ADMIN)
    assert demoted.value.code == "owner_transfer_required"
    db.rollback()
    db.refresh(owner)
    assert owner.role == store.ROLE_OWNER
    assert owner.disabled_at is None


def test_database_constraint_rejects_a_second_owner(db) -> None:
    from sqlalchemy.exc import IntegrityError

    store.create_user(db, login="unique-owner-one", password="owner-password-1", role=store.ROLE_OWNER)
    db.commit()
    with pytest.raises(IntegrityError):
        store.create_user(
            db,
            login="unique-owner-two",
            password="owner-password-2",
            role=store.ROLE_OWNER,
        )
    db.rollback()
    assert _count(db, store.ROLE_OWNER) == 1


def test_downgrade_with_owner_requires_approved_rollback_and_preserves_data(db) -> None:
    config = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    starting_revision = db.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
    owner = store.create_user(
        db, login="rollback-owner", password="owner-password-1", role=store.ROLE_OWNER
    )
    db.commit()

    with pytest.raises(
        RuntimeError,
        match="restore a matching pre-0004 database backup or use a separately approved operator rollback",
    ):
        command.downgrade(config, "0003_session_activations")

    db.rollback()
    db.refresh(owner)
    assert owner.role == store.ROLE_OWNER
    assert db.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == starting_revision


def test_password_role_and_disable_enable_transitions_revoke_credentials(db) -> None:
    user = store.create_user(db, login="credential-user", password="user-password-1")
    first = store.issue_tokens(db, user_id=user.id)
    first_web, _ = session_store.issue_admin_web_session(db, user_id=user.id)
    db.commit()

    store.set_password(db, user, "replacement-password-1")
    db.commit()
    assert store.resolve_access_token(db, first.access_token).code == "token_invalid"
    db.refresh(first_web)
    assert first_web.revoked_at is not None

    second = store.issue_tokens(db, user_id=user.id)
    second_web, _ = session_store.issue_admin_web_session(db, user_id=user.id)
    db.commit()
    store.set_user_disabled(db, user, True)
    db.commit()
    assert store.resolve_access_token(db, second.access_token).code == "user_disabled"
    db.refresh(second_web)
    assert second_web.revoked_at is not None

    store.set_user_disabled(db, user, False)
    db.commit()
    assert store.resolve_access_token(db, second.access_token).code == "token_invalid"


def test_concurrent_claims_cannot_create_two_owners(db) -> None:
    candidates = [
        store.create_user(db, login=f"concurrent-admin-{i}", password="password-123456", role=store.ROLE_ADMIN)
        for i in range(2)
    ]
    db.commit()
    barrier = Barrier(2)

    def claim(user_id: str) -> str:
        with Session(db.get_bind(), expire_on_commit=False) as worker_db:
            candidate = worker_db.get(store.User, user_id)
            assert candidate is not None
            barrier.wait(timeout=10)
            try:
                store.claim_owner(worker_db, candidate)
                worker_db.commit()
                return "claimed"
            except store.RoleError:
                worker_db.rollback()
                return "rejected"

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(claim, (user.id for user in candidates)))

    assert sorted(outcomes) == ["claimed", "rejected"]
    db.expire_all()
    assert _count(db, store.ROLE_OWNER) == 1
    assert _count(db, store.ROLE_ADMIN) == 1


def test_cli_owner_claim_requires_explicit_transfer_and_can_transfer(db, capsys) -> None:
    from kanade import cli

    owner = store.create_user(
        db, login="cli-owner", password="owner-password-1", role=store.ROLE_OWNER
    )
    target = store.create_user(
        db, login="cli-target", password="admin-password-1", role=store.ROLE_ADMIN
    )
    db.commit()

    assert cli.main(["owner", "claim", "--login", "cli-target"]) == 1
    assert "pass --transfer" in capsys.readouterr().err
    db.refresh(owner)
    db.refresh(target)
    assert owner.role == store.ROLE_OWNER
    assert target.role == store.ROLE_ADMIN

    assert cli.main(["owner", "claim", "--login", "cli-target", "--transfer"]) == 0
    assert "ownership transferred" in capsys.readouterr().out
    db.refresh(owner)
    db.refresh(target)
    assert owner.role == store.ROLE_ADMIN
    assert target.role == store.ROLE_OWNER


def test_user_role_cli_cannot_assign_owner(db, capsys) -> None:
    from kanade import cli

    store.create_user(db, login="ordinary-cli", password="user-password-1")
    db.commit()

    with pytest.raises(SystemExit) as rejected:
        cli.main(["user", "role", "--login", "ordinary-cli", "--role", "owner"])
    assert rejected.value.code == 2


def test_user_role_cli_revokes_credentials(db, capsys) -> None:
    from kanade import cli

    user = store.create_user(
        db, login="role-cli-user", password="user-password-1", role=store.ROLE_USER
    )
    issued = store.issue_tokens(db, user_id=user.id)
    web_session, _ = session_store.issue_admin_web_session(db, user_id=user.id)
    db.commit()

    assert cli.main(["user", "role", "--login", "role-cli-user", "--role", "admin"]) == 0
    assert "role changed from user to admin" in capsys.readouterr().out
    assert store.resolve_access_token(db, issued.access_token).code == "token_invalid"
    db.refresh(web_session)
    assert web_session.revoked_at is not None
