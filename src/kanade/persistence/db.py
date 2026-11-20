from collections.abc import Iterator
from functools import lru_cache

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import DeclarativeBase, Session

from kanade.settings import settings


class Base(DeclarativeBase):
    pass


@lru_cache
def engine() -> Engine:
    return create_engine(settings().database_url, pool_pre_ping=True, hide_parameters=True)


def get_db() -> Iterator[Session]:
    with Session(engine(), expire_on_commit=False) as session:
        yield session
