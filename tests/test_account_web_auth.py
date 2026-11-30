"""Browser account sessions and constrained administrator account management."""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from kanade.persistence import identity as identity_store
from kanade.security import identity as security_identity

ORIGIN = "https://accounts.example.test"
ACCOUNT_LOGIN = "account@example.test"
ACCOUNT_PASSWORD = "account-password-1"
ADMIN_LOGIN = "admin@example.test"
ADMIN_PASSWORD = "admin-password-1"
OWNER_LOGIN = "owner@example.test"
OWNER_PASSWORD = "owner-password-1"


@pytest.fixture
def admin_app() -> FastAPI:
    from kanade.main import app

    return app


def _login(client: TestClient, path: str, login: str, password: str):
    return client.post(
        path,
        json={"login": login, "password": password},
        headers={"Origin": str(client.base_url)},
    )


def _write_headers(client: TestClient, csrf: str, origin: str | None = "same"):
    actual_origin = str(client.base_url) if origin == "same" else origin
    return {"Origin": actual_origin, "X-CSRF-Token": csrf}


def _account_csrf(client: TestClient) -> str:
    response = client.get("/v1/account/web/session")
    assert response.status_code == 200, response.text
    return response.json()["csrf_token"]


def _admin_csrf(client: TestClient) -> str:
    response = client.get("/v1/admin/web/session")
    assert response.status_code == 200, response.text
    return response.json()["csrf_token"]


def _account_user(db: Session, *, login: str = ACCOUNT_LOGIN):
    user = identity_store.create_user(
        db, login=login, password=ACCOUNT_PASSWORD, role=identity_store.ROLE_USER
    )
    db.commit()
    return user


def _admin_user(db: Session):
    user = identity_store.create_user(
        db, login=ADMIN_LOGIN, password=ADMIN_PASSWORD, role=identity_store.ROLE_ADMIN
    )
    db.commit()
    return user


def _owner_user(db: Session):
    user = identity_store.create_user(
        db, login=OWNER_LOGIN, password=OWNER_PASSWORD, role=identity_store.ROLE_OWNER
    )
    db.commit()
    return user


def test_account_login_has_portal_cookie_and_no_bearer_tokens(
    admin_app: FastAPI, db: Session
) -> None:
    user = _account_user(db)
    with TestClient(admin_app, base_url=ORIGIN) as client:
        response = _login(client, "/v1/account/web/login", ACCOUNT_LOGIN, ACCOUNT_PASSWORD)
        assert response.status_code == 204, response.text
        assert response.content == b""
        set_cookie = response.headers["set-cookie"]
        assert "__Host-kanade_account=" in set_cookie
        assert "Secure" in set_cookie
        assert "HttpOnly" in set_cookie
        assert "SameSite=strict" in set_cookie
        assert "Path=/" in set_cookie
        assert "kanade_admin=" not in set_cookie

        session_response = client.get("/v1/account/web/session")
        assert session_response.status_code == 200
        assert session_response.json()["login"] == ACCOUNT_LOGIN
        assert session_response.json()["role"] == identity_store.ROLE_USER
        assert len(session_response.json()["csrf_token"]) == 64

        token_count = db.execute(
            select(func.count()).select_from(identity_store.AccessToken)
        ).scalar_one()
        assert token_count == 0
        installation_count = db.execute(
            select(func.count()).select_from(identity_store.Installation)
        ).scalar_one()
        assert installation_count == 0

        # The browser is signed in, but the user lacks administrative rights.
        admin_session = client.get("/v1/admin/web/session")
        assert admin_session.status_code == 403
        assert client.get("/v1/admin/accounts").status_code == 403
    assert user.role == identity_store.ROLE_USER


def test_account_login_requires_exact_origin(admin_app: FastAPI, db: Session) -> None:
    _account_user(db)
    with TestClient(admin_app, base_url=ORIGIN) as client:
        bad_origin = client.post(
            "/v1/account/web/login",
            json={"login": ACCOUNT_LOGIN, "password": ACCOUNT_PASSWORD},
            headers={"Origin": "https://evil.example"},
        )
        assert bad_origin.status_code == 403
        assert bad_origin.json()["detail"]["code"] == "origin_mismatch"

    with TestClient(admin_app, base_url="http://accounts.example.test") as client:
        insecure = client.post(
            "/v1/account/web/login",
            json={"login": ACCOUNT_LOGIN, "password": ACCOUNT_PASSWORD},
            headers={"Origin": "http://accounts.example.test"},
        )
        assert insecure.status_code == 204


def test_account_session_lists_only_live_owned_installations(
    admin_app: FastAPI, db: Session
) -> None:
    user = _account_user(db)
    other = identity_store.create_user(
        db, login="other@example.test", password="other-password-1"
    )
    own_live = identity_store.create_installation(
        db,
        owner_id=user.id,
        role="client",
        public_key=security_identity.build_keypair()[0],
        label="My client",
    )
    own_revoked = identity_store.create_installation(
        db,
        owner_id=user.id,
        role="host",
        public_key=security_identity.build_keypair()[0],
        label="Revoked host",
    )
    identity_store.revoke_installation(db, own_revoked)
    identity_store.create_installation(
        db,
        owner_id=other.id,
        role="host",
        public_key=security_identity.build_keypair()[0],
        label="Other host",
    )
    db.commit()

    # Public keys are valid persisted installation fields but never appear in
    # the account API response.
    with TestClient(admin_app, base_url=ORIGIN) as client:
        login = _login(client, "/v1/account/web/login", ACCOUNT_LOGIN, ACCOUNT_PASSWORD)
        assert login.status_code == 204
        result = client.get("/v1/account/web/installations")
        assert result.status_code == 200, result.text
        body = result.json()
        assert len(body["installations"]) == 1
        item = body["installations"][0]
        assert item["id"] == own_live.id
        assert item["label"] == "My client"
        assert item["role"] == "client"
        assert "public_key" not in item
        assert "owner_id" not in item
        assert "password_hash" not in result.text


def test_account_logout_enforces_csrf_and_revokes_cookie(
    admin_app: FastAPI, db: Session
) -> None:
    _account_user(db)
    with TestClient(admin_app, base_url=ORIGIN) as client:
        assert _login(
            client, "/v1/account/web/login", ACCOUNT_LOGIN, ACCOUNT_PASSWORD
        ).status_code == 204
        csrf = _account_csrf(client)

        missing = client.post(
            "/v1/account/web/logout", headers={"Origin": str(client.base_url)}
        )
        assert missing.status_code == 403
        assert missing.json()["detail"]["code"] == "csrf_token_invalid"
        assert client.get("/v1/account/web/session").status_code == 200

        cross_origin = client.post(
            "/v1/account/web/logout",
            headers=_write_headers(client, csrf, "https://evil.example"),
        )
        assert cross_origin.status_code == 403
        assert client.get("/v1/account/web/session").status_code == 200

        logged_out = client.post(
            "/v1/account/web/logout", headers=_write_headers(client, csrf)
        )
        assert logged_out.status_code == 204
        cleared_cookie = logged_out.headers["set-cookie"]
        assert "kanade_account=" in cleared_cookie
        assert "Secure" in cleared_cookie
        assert "HttpOnly" in cleared_cookie
        assert "SameSite=strict" in cleared_cookie
        assert "max-age=0" in cleared_cookie.lower() or "expires=" in cleared_cookie.lower()
        assert client.get("/v1/account/web/session").status_code == 401


def test_account_session_uses_current_role_and_disabled_gate(
    admin_app: FastAPI, db: Session
) -> None:
    user = _account_user(db)
    with TestClient(admin_app, base_url=ORIGIN) as client:
        assert _login(
            client, "/v1/account/web/login", ACCOUNT_LOGIN, ACCOUNT_PASSWORD
        ).status_code == 204

        user.role = identity_store.ROLE_ADMIN
        db.commit()
        current = client.get("/v1/account/web/session")
        assert current.status_code == 401
        assert client.get("/v1/admin/accounts").status_code == 401
        assert client.get("/v1/admin/ice-services/default").status_code == 401
        assert _login(client, "/v1/account/web/login", ACCOUNT_LOGIN, ACCOUNT_PASSWORD).status_code == 204
        assert client.get("/v1/admin/accounts").status_code == 200
        user.role = identity_store.ROLE_USER
        db.commit()
        assert client.get("/v1/admin/accounts").status_code == 401
        assert _login(client, "/v1/account/web/login", ACCOUNT_LOGIN, ACCOUNT_PASSWORD).status_code == 204
        assert client.get("/v1/admin/accounts").status_code == 403

        identity_store.set_user_disabled(db, user, True)
        db.commit()
        assert client.get("/v1/account/web/session").status_code == 401
        assert client.get("/v1/account/web/installations").status_code == 401


def test_admin_account_listing_is_gated_and_non_sensitive(
    admin_app: FastAPI, db: Session
) -> None:
    admin = _admin_user(db)
    target = _account_user(db, login="listed@example.test")
    with TestClient(admin_app, base_url=ORIGIN) as client:
        assert client.get("/v1/admin/accounts").status_code == 401
        assert _login(client, "/v1/account/web/login", ADMIN_LOGIN, ADMIN_PASSWORD).status_code == 204
        result = client.get("/v1/admin/accounts")
        assert result.status_code == 200, result.text
        assert set(result.json()) == {"accounts"}
        accounts = result.json()["accounts"]
        assert {row["id"] for row in accounts} == {admin.id, target.id}
        for row in accounts:
            assert set(row) == {"id", "login", "display_name", "role", "disabled_at", "created_at"}
            assert "password_hash" not in row
        assert "password_hash" not in result.text
        assert ACCOUNT_PASSWORD not in result.text


def test_admin_can_create_user_but_only_owner_can_create_admin(
    admin_app: FastAPI, db: Session
) -> None:
    admin = _admin_user(db)
    _owner_user(db)
    with TestClient(admin_app, base_url=ORIGIN) as admin_client:
        assert _login(
            admin_client, "/v1/account/web/login", ADMIN_LOGIN, ADMIN_PASSWORD
        ).status_code == 204
        admin_csrf = _account_csrf(admin_client)

        created_user = admin_client.post(
            "/v1/admin/accounts",
            json={"login": "created-user@example.test", "password": "created-password-1", "role": "user"},
            headers=_write_headers(admin_client, admin_csrf),
        )
        assert created_user.status_code == 201, created_user.text
        assert created_user.json()["role"] == identity_store.ROLE_USER
        assert "password_hash" not in created_user.json()

        denied_admin = admin_client.post(
            "/v1/admin/accounts",
            json={"login": "attempted-admin@example.test", "password": "created-password-1", "role": "admin"},
            headers=_write_headers(admin_client, admin_csrf),
        )
        assert denied_admin.status_code == 403
        assert denied_admin.json()["detail"]["code"] == "owner_required"

        no_csrf = admin_client.post(
            "/v1/admin/accounts",
            json={"login": "no-csrf@example.test", "password": "created-password-1", "role": "user"},
            headers={"Origin": str(admin_client.base_url)},
        )
        assert no_csrf.status_code == 403
        assert no_csrf.json()["detail"]["code"] == "csrf_token_invalid"

    with TestClient(admin_app, base_url=ORIGIN) as owner_client:
        assert _login(
            owner_client, "/v1/account/web/login", OWNER_LOGIN, OWNER_PASSWORD
        ).status_code == 204
        owner_csrf = _account_csrf(owner_client)
        created_admin = owner_client.post(
            "/v1/admin/accounts",
            json={"login": "created-admin@example.test", "password": "created-password-2", "role": "admin"},
            headers=_write_headers(owner_client, owner_csrf),
        )
        assert created_admin.status_code == 201, created_admin.text
        assert created_admin.json()["role"] == identity_store.ROLE_ADMIN

        duplicate = owner_client.post(
            "/v1/admin/accounts",
            json={"login": "CREATED-ADMIN@example.test", "password": "created-password-2", "role": "user"},
            headers=_write_headers(owner_client, owner_csrf),
        )
        assert duplicate.status_code == 409
        assert duplicate.json()["detail"]["code"] == "login_exists"

        owner_role_request = owner_client.post(
            "/v1/admin/accounts",
            json={"login": "owner-elevation@example.test", "password": "created-password-2", "role": "owner"},
            headers=_write_headers(owner_client, owner_csrf),
        )
        assert owner_role_request.status_code == 422
        assert identity_store.get_user_by_login(db, "owner-elevation@example.test") is None

    assert identity_store.get_user_by_login(db, "attempted-admin@example.test") is None
    assert identity_store.get_user_by_login(db, "no-csrf@example.test") is None
    assert identity_store.get_user_by_login(db, OWNER_LOGIN).role == identity_store.ROLE_OWNER


def test_account_management_rejects_user_even_with_other_admin_cookie(
    admin_app: FastAPI, db: Session
) -> None:
    _admin_user(db)
    user = _account_user(db)

    with TestClient(admin_app, base_url=ORIGIN) as user_client:
        # A new ordinary login replaces the privileged identity in the jar.
        assert _login(
            user_client, "/v1/admin/web/login", ADMIN_LOGIN, ADMIN_PASSWORD
        ).status_code == 204
        assert _login(
            user_client, "/v1/account/web/login", ACCOUNT_LOGIN, ACCOUNT_PASSWORD
        ).status_code == 204
        user_csrf = _account_csrf(user_client)
        listed = user_client.get("/v1/admin/accounts")
        assert listed.status_code == 403
        created = user_client.post(
            "/v1/admin/accounts",
            json={"login": "forbidden@example.test", "password": "forbidden-password-1", "role": "user"},
            headers=_write_headers(user_client, user_csrf),
        )
        assert created.status_code == 403
        assert identity_store.get_user_by_login(db, "forbidden@example.test") is None

    assert user.role == identity_store.ROLE_USER


def test_account_management_rejects_csrf_from_another_account_session(
    admin_app: FastAPI, db: Session
) -> None:
    _admin_user(db)
    _account_user(db)

    with TestClient(admin_app, base_url=ORIGIN) as admin_client:
        assert _login(
            admin_client, "/v1/account/web/login", ADMIN_LOGIN, ADMIN_PASSWORD
        ).status_code == 204
        admin_cookie = admin_client.cookies.get("__Host-kanade_account")
        assert admin_cookie

    with TestClient(admin_app, base_url=ORIGIN) as user_client:
        assert _login(
            user_client, "/v1/account/web/login", ACCOUNT_LOGIN, ACCOUNT_PASSWORD
        ).status_code == 204
        other_csrf = _account_csrf(user_client)
        result = user_client.post(
            "/v1/admin/accounts",
            json={"login": "cross-cookie@example.test", "password": "forbidden-password-1", "role": "user"},
            headers={
                "Cookie": f"__Host-kanade_account={admin_cookie}",
                "Origin": str(user_client.base_url),
                "X-CSRF-Token": other_csrf,
            },
        )
        assert result.status_code == 403
        assert result.json()["detail"]["code"] == "csrf_token_invalid"
        assert identity_store.get_user_by_login(db, "cross-cookie@example.test") is None


def test_device_bearer_cannot_manage_accounts(
    admin_app: FastAPI, db: Session
) -> None:
    owner = _owner_user(db)
    machine = identity_store.create_user(
        db,
        login="machine-admin@example.test",
        password="machine-password-1",
        role=identity_store.ROLE_ADMIN,
    )
    installation = identity_store.create_installation(
        db,
        owner_id=machine.id,
        role="host",
        public_key=security_identity.build_keypair()[0],
    )
    issued = identity_store.issue_tokens(
        db, user_id=machine.id, installation_id=installation.id
    )
    db.commit()

    with TestClient(admin_app, base_url=ORIGIN) as client:
        # Even when an owner account cookie is present, a bearer cannot supply
        # the identity for an account-management operation.
        assert _login(
            client, "/v1/account/web/login", OWNER_LOGIN, OWNER_PASSWORD
        ).status_code == 204
        owner_csrf = _account_csrf(client)
        headers = {"Authorization": f"Bearer {issued.access_token}"}
        listed = client.get("/v1/admin/accounts", headers=headers)
        assert listed.status_code == 403
        created = client.post(
            "/v1/admin/accounts",
            json={"login": "machine-created@example.test", "password": "forbidden-password-1", "role": "admin"},
            headers={**headers, "Origin": str(client.base_url), "X-CSRF-Token": owner_csrf},
        )
        assert created.status_code == 403
        assert identity_store.get_user_by_login(db, "machine-created@example.test") is None
        assert owner.role == identity_store.ROLE_OWNER
