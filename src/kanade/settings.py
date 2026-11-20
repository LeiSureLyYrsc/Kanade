import os
from dataclasses import dataclass
from functools import lru_cache

from sqlalchemy.engine import make_url


@dataclass(frozen=True)
class Settings:
    database_url: str
    secret: bytes


@lru_cache
def settings() -> Settings:
    url = os.environ.get("KANADE_DATABASE_URL", "")
    if not url or make_url(url).drivername != "postgresql+psycopg":
        raise RuntimeError("Set KANADE_DATABASE_URL to a postgresql+psycopg URL")
    secret = os.environ.get("KANADE_SECRET", "").encode()
    if len(secret) < 32:
        raise RuntimeError("Set KANADE_SECRET to at least 32 random bytes (encoded as text)")
    return Settings(url, secret)
