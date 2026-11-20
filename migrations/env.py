from alembic import context

from kanade.persistence import identity, pairing, sessions  # register mapped tables
from kanade.persistence.db import Base, engine
from kanade.settings import settings


if context.is_offline_mode():
    context.configure(url=settings().database_url, target_metadata=Base.metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()
else:
    with engine().connect() as connection:
        context.configure(connection=connection, target_metadata=Base.metadata)
        with context.begin_transaction():
            context.run_migrations()
