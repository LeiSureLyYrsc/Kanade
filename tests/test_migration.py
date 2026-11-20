from alembic import command
from alembic.config import Config
from sqlalchemy import inspect
from pathlib import Path

from kanade.persistence.db import Base, engine


def test_initial_revision_matches_models_and_round_trips(isolated_database):
    config = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    command.check(config)
    assert set(inspect(engine()).get_table_names()) == {*Base.metadata.tables, "alembic_version"}
    command.downgrade(config, "base")
    assert not (set(inspect(engine()).get_table_names()) & set(Base.metadata.tables))
    command.upgrade(config, "head")
    command.check(config)
