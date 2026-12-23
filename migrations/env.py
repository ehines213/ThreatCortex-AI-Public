from alembic import context

from threatcortex.db.connection import database_engine
from threatcortex.db.models import Base

with database_engine(migration=True).connect() as connection:
    context.configure(connection=connection, target_metadata=Base.metadata)
    with context.begin_transaction():
        context.run_migrations()
