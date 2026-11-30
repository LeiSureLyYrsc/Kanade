from alembic import context

from kanade.persistence import device_grants, host_bindings, identity, pairing, sessions  # register mapped tables
from kanade.persistence.db import Base, engine
from kanade.settings import settings

#: Config attribute set before any migration runs: the revision stored in
#: ``alembic_version`` when the ``upgrade``/``downgrade`` command started
#: (``None`` for a brand-new database).  Data-seeding migrations read it to
#: tell a pre-existing -- possibly completely empty -- deployment from a
#: fresh install.  See migration 0002_ice_services.
PRE_MIGRATION_REVISION_ATTRIBUTE = "kanade_pre_migration_revision"


def _record_pre_migration_revision() -> None:
    # ``get_current_revision`` reads the version table without creating it;
    # it returns None both for a fresh database and, in offline mode, when
    # no starting revision was supplied.
    current = context.get_context().get_current_revision()
    context.config.attributes[PRE_MIGRATION_REVISION_ATTRIBUTE] = current


if context.is_offline_mode():
    context.configure(url=settings().database_url, target_metadata=Base.metadata, literal_binds=True)
    _record_pre_migration_revision()
    with context.begin_transaction():
        context.run_migrations()
else:
    with engine().connect() as connection:
        context.configure(connection=connection, target_metadata=Base.metadata)
        _record_pre_migration_revision()
        with context.begin_transaction():
            context.run_migrations()
