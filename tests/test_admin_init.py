"""First-run owner bootstrap CLI tests against disposable PostgreSQL."""

from __future__ import annotations

import argparse
import builtins
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Lock, get_ident

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from kanade import cli
from kanade.persistence import identity as store
from kanade.security import identity as sec


def _prompt_credentials(monkeypatch, login: str, passwords: tuple[str, str]) -> None:
    monkeypatch.setattr(cli, "_interactive_tty_available", lambda: True)
    monkeypatch.setattr(builtins, "input", lambda prompt: login)
    values = iter(passwords)
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: next(values))


def _owner_count(db) -> int:
    return int(
        db.execute(
            select(func.count()).select_from(store.User).where(store.User.role == store.ROLE_OWNER)
        ).scalar_one()
    )


def _legacy_admin_count(db) -> int:
    return int(
        db.execute(
            select(func.count()).select_from(store.User).where(store.User.role == store.ROLE_ADMIN)
        ).scalar_one()
    )


def test_check_exit_status_does_not_confuse_legacy_admin_with_owner(db, capsys) -> None:
    assert cli.main(["init-admin", "--check"]) == 3
    assert "no owner exists" in capsys.readouterr().out

    user = store.create_user(db, login="ordinary", password="ordinary-password-1")
    db.commit()
    assert cli.main(["init-admin", "--check"]) == 3
    assert _owner_count(db) == 0

    admin = store.create_user(
        db, login="disabled-admin", password="admin-password-1", role=store.ROLE_ADMIN
    )
    store.set_user_disabled(db, admin, True)
    db.commit()

    assert cli.main(["init-admin", "--check"]) == 3
    output = capsys.readouterr().out
    assert "explicit owner claim is required" in output
    assert "disabled-admin" not in output
    assert db.get(store.User, user.id) is not None
    assert _owner_count(db) == 0


def test_init_admin_does_not_auto_elect_a_single_legacy_admin(
    db, monkeypatch, capsys
) -> None:
    legacy = store.create_user(
        db, login="sole-legacy-admin", password="legacy-password-123", role=store.ROLE_ADMIN
    )
    db.commit()
    _prompt_credentials(monkeypatch, "new-owner", ("test-only-bootstrap-password",) * 2)

    assert cli.main(["init-admin"]) == 1
    response = capsys.readouterr()
    assert "owner claim --login" in response.err
    assert _owner_count(db) == 0
    assert _legacy_admin_count(db) == 1
    db.refresh(legacy)
    assert legacy.role == store.ROLE_ADMIN


def test_init_admin_does_not_auto_elect_ambiguous_legacy_admins(db, monkeypatch, capsys) -> None:
    first = store.create_user(
        db, login="legacy-admin-one", password="legacy-password-123", role=store.ROLE_ADMIN
    )
    second = store.create_user(
        db, login="legacy-admin-two", password="legacy-password-456", role=store.ROLE_ADMIN
    )
    db.commit()

    assert cli.main(["init-admin", "--check"]) == 3
    assert "explicit owner claim" in capsys.readouterr().out
    assert cli.main(["init-admin"]) == 1
    assert "owner claim --login" in capsys.readouterr().err
    assert _owner_count(db) == 0
    assert _legacy_admin_count(db) == 2
    db.refresh(first)
    db.refresh(second)
    assert first.role == second.role == store.ROLE_ADMIN


def test_init_admin_creates_owner_web_login_and_rerun_is_idempotent(
    db, monkeypatch, capsys
) -> None:
    password = "test-only-bootstrap-password"
    ordinary = store.create_user(db, login="ordinary-user", password="ordinary-password-1")
    db.commit()
    _prompt_credentials(monkeypatch, "first-admin", (password, password))

    assert cli.main(["init-admin"]) == 0
    assert _owner_count(db) == 1
    assert db.get(store.User, ordinary.id) is not None
    created = capsys.readouterr()
    assert "created owner first-admin" in created.out
    assert password not in created.out + created.err

    # A rerun short-circuits before terminal detection or either credential prompt.
    monkeypatch.setattr(cli, "_interactive_tty_available", lambda: False)
    monkeypatch.setattr(
        cli.getpass,
        "getpass",
            lambda prompt: pytest.fail("an existing owner must not trigger a password prompt"),
    )
    assert cli.main(["init-admin"]) == 0
    assert "already exists" in capsys.readouterr().out
    assert _owner_count(db) == 1

    from kanade.main import app

    with TestClient(app, base_url="https://admin.example.test") as client:
        response = client.post(
            "/v1/account/web/login",
            json={"login": "first-admin", "password": password},
            headers={"Origin": "https://admin.example.test"},
        )
    assert response.status_code == 204, response.text


def test_init_admin_does_not_promote_or_overwrite_login_collision(
    db, monkeypatch, capsys
) -> None:
    original = store.create_user(
        db, login="Existing", password="ordinary-password-1", role=store.ROLE_USER
    )
    db.commit()
    attempted_password = "test-only-bootstrap-password"
    _prompt_credentials(monkeypatch, "existing", (attempted_password, attempted_password))

    assert cli.main(["init-admin"]) == 1
    response = capsys.readouterr()
    assert "login already exists" in response.err
    assert attempted_password not in response.out + response.err
    db.refresh(original)
    assert original.role == store.ROLE_USER
    assert sec.verify_password(original.password_hash, "ordinary-password-1")
    assert _owner_count(db) == 0


@pytest.mark.parametrize(
    ("passwords", "error"),
    [
        (("short", "short"), "at least"),
        (("test-only-first-password", "test-only-other-password"), "do not match"),
        (("a" * 1025, "a" * 1025), "at most 1024"),
    ],
)
def test_init_admin_rejects_weak_or_mismatched_password_without_creation(
    db, monkeypatch, capsys, passwords, error
) -> None:
    _prompt_credentials(monkeypatch, "candidate-admin", passwords)

    assert cli.main(["init-admin"]) == 1
    response = capsys.readouterr()
    assert error in response.err
    assert all(password not in response.out + response.err for password in passwords)
    assert _owner_count(db) == 0


def test_init_admin_requires_tty_before_collecting_credentials(db, monkeypatch, capsys) -> None:
    monkeypatch.setattr(cli, "_interactive_tty_available", lambda: False)
    monkeypatch.setattr(
        builtins, "input", lambda prompt: pytest.fail("must not prompt without a TTY")
    )
    monkeypatch.setattr(
        cli.getpass, "getpass", lambda prompt: pytest.fail("must not prompt without a TTY")
    )

    assert cli.main(["init-admin"]) == 1
    assert "interactive terminal" in capsys.readouterr().err
    assert _owner_count(db) == 0


def test_init_admin_does_not_allow_getpass_echo_fallback(db, monkeypatch, capsys) -> None:
    import getpass

    monkeypatch.setattr(cli, "_interactive_tty_available", lambda: True)
    monkeypatch.setattr(builtins, "input", lambda prompt: "candidate-admin")

    def echo_fallback(prompt: str) -> str:
        import warnings

        warnings.warn("password would be echoed", getpass.GetPassWarning)
        return "test-only-password-that-must-not-be-used"

    monkeypatch.setattr(cli.getpass, "getpass", echo_fallback)
    assert cli.main(["init-admin"]) == 1
    response = capsys.readouterr()
    assert "could not read administrator credentials" in response.err
    assert "password would be echoed" not in response.out + response.err
    assert "test-only-password-that-must-not-be-used" not in response.out + response.err
    assert _owner_count(db) == 0


def test_init_admin_check_database_error_uses_error_exit_without_details(
    monkeypatch, capsys
) -> None:
    monkeypatch.setattr(
        cli,
        "_admin_exists",
        lambda: (_ for _ in ()).throw(RuntimeError("private")),
    )
    assert cli.main(["init-admin", "--check"]) == 1
    response = capsys.readouterr()
    assert "could not check administrator accounts" in response.err
    assert "private" not in response.out + response.err


def test_concurrent_independent_bootstrap_attempts_create_exactly_one_owner(
    db, monkeypatch, capsys
) -> None:
    # Both attempts complete credential collection before either can acquire the
    # final table lock, modeling independent CLI processes at the race boundary.
    prompted_twice = Barrier(2)
    calls: dict[int, int] = {}
    calls_lock = Lock()

    monkeypatch.setattr(cli, "_interactive_tty_available", lambda: True)
    monkeypatch.setattr(
        builtins,
        "input",
        lambda prompt: f"concurrent-admin-{get_ident()}",
    )

    def password_prompt(prompt: str) -> str:
        thread = get_ident()
        with calls_lock:
            count = calls.get(thread, 0)
            calls[thread] = count + 1
        if count == 1:
            prompted_twice.wait(timeout=10)
        return f"test-only-concurrent-password-{thread}"

    monkeypatch.setattr(cli.getpass, "getpass", password_prompt)

    def initialize() -> int:
        return cli.cmd_init_admin(argparse.Namespace(check=False))

    with ThreadPoolExecutor(max_workers=2) as workers:
        assert sorted(workers.map(lambda _: initialize(), range(2))) == [0, 0]

    assert _owner_count(db) == 1
    assert capsys.readouterr().err == ""
