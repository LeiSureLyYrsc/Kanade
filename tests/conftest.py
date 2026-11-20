"""A new private PostgreSQL schema per case. Never truncate a developer database."""
import os
from pathlib import Path
from uuid import uuid4

import pytest
from argon2 import PasswordHasher
from argon2.low_level import Type
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from kanade.persistence.db import engine
from kanade.settings import settings


@pytest.fixture
def isolated_database(monkeypatch):
    # Matrix cases exercise the real Argon2id format and verification, with a
    # smaller cost only in this fixture. Unit tests outside it cover the shipped
    # hasher. Production code has no switch for lowering the work factor.
    from kanade.security import identity
    monkeypatch.setattr(identity, "_password_hasher", PasswordHasher(
        time_cost=1, memory_cost=1024, parallelism=1, type=Type.ID,
    ))
    raw = os.environ.get("KANADE_TEST_DATABASE_URL")
    if not raw:
        pytest.fail("KANADE_TEST_DATABASE_URL must name a disposable PostgreSQL database")
    url = make_url(raw)
    if url.drivername != "postgresql+psycopg" or not (url.database or "").endswith("_test"):
        pytest.fail("Use a postgresql+psycopg URL whose database name ends in _test")
    schema = "case_" + uuid4().hex
    admin = create_engine(url, hide_parameters=True)
    with admin.begin() as c:
        c.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
    scoped = url.update_query_dict({"options": f"-csearch_path={schema}"})
    monkeypatch.setenv("KANADE_DATABASE_URL", scoped.render_as_string(hide_password=False))
    monkeypatch.setenv("KANADE_SECRET", uuid4().hex + uuid4().hex)
    settings.cache_clear()
    engine.cache_clear()
    try:
        command.upgrade(Config(str(Path(__file__).resolve().parents[1] / "alembic.ini")), "head")
        yield
    finally:
        engine().dispose()
        engine.cache_clear()
        settings.cache_clear()
        with admin.begin() as c:
            c.exec_driver_sql(f'DROP SCHEMA "{schema}" CASCADE')
        admin.dispose()


@pytest.fixture
def db(isolated_database):
    with Session(engine(), expire_on_commit=False) as session:
        yield session


@pytest.fixture
def client(isolated_database):
    from kanade.main import app

    with TestClient(app) as client:
        yield client
