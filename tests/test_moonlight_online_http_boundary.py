"""Exercise the online session routes without a socket or database."""

from fastapi.testclient import TestClient

from kanade.main import app
from kanade.persistence.db import get_db


def test_anonymous_online_session_operations_do_not_use_database(monkeypatch):
    class NoDatabase:
        def __getattr__(self, _):
            raise AssertionError("anonymous request used database")

    monkeypatch.setitem(app.dependency_overrides, get_db, lambda: NoDatabase())
    with TestClient(app, base_url="https://kanade.test") as client:
        responses = (
            client.get("/v1/sessions/current"),
            client.post("/v1/sessions/fixture/activate", json={}),
        )
        for response in responses:
            assert response.status_code == 401
            assert response.json()["detail"]["code"] == "token_missing"
            assert response.headers["cache-control"] == "no-store"
