"""Fixtures for the audit integrity suite.

Two backends, chosen by the ``AUDIT_TEST_DSN`` environment variable:

* unset -> a throw-away SQLite file under ``tmp_path``;
* ``postgresql+psycopg://..`` -> a throw-away schema in that PostgreSQL 16
  server, dropped on teardown.

Every test gets its own schema (or its own database file) and its own tenant
ids, so the suite is safe to run in parallel and leaves the server as it found
it.
"""

from __future__ import annotations

import os
import uuid
from dataclasses import dataclass

import pytest
import sqlalchemy as sa

from audit.schema import create_schema
from audit.writer import AuditWriter

DSN_ENV = "AUDIT_TEST_DSN"


@dataclass(frozen=True)
class Tenant:
    org_id: uuid.UUID
    site_id: uuid.UUID


@dataclass
class DbHarness:
    engine: sa.Engine
    backend: str
    schema: str | None
    tenant: Tenant

    def connect(self) -> sa.Connection:
        return self.engine.connect()

    def writer(self, conn: sa.Connection) -> AuditWriter:
        return AuditWriter(conn)


class _SchemaRouter:
    """Per-test schema name handed to pooled PostgreSQL connections.

    PostgreSQL is reached over a tunnel, so every physical connection is
    expensive. One engine is created per session and each checkout points its
    ``search_path`` at the schema the current test owns, which keeps the suite
    fast without letting two tests share a table.
    """

    current: str | None = None


@pytest.fixture(scope="session")
def backend_name() -> str:
    dsn = os.environ.get(DSN_ENV, "").strip()
    if not dsn:
        return "sqlite"
    if dsn.startswith("postgresql"):
        return "postgresql"
    raise RuntimeError(f"{DSN_ENV} must be a postgresql+psycopg:// DSN when set")


@pytest.fixture(scope="session")
def pg_engine(backend_name):
    dsn = os.environ.get(DSN_ENV, "").strip()
    if backend_name != "postgresql":
        yield None
        return
    engine = sa.create_engine(dsn, pool_size=4, max_overflow=8, pool_pre_ping=True)

    @sa.event.listens_for(engine, "checkout")
    def _point_at_test_schema(dbapi_connection, connection_record, connection_proxy):
        schema = _SchemaRouter.current
        if not schema:
            return
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute(f'SET search_path TO "{schema}", public')
        finally:
            cursor.close()

    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture()
def db(tmp_path, backend_name, pg_engine) -> DbHarness:
    """A fresh, empty audit schema; every test gets its own."""
    schema: str | None = None
    if backend_name == "postgresql":
        schema = f"audit_it_{uuid.uuid4().hex[:12]}"
        with pg_engine.begin() as conn:
            conn.execute(sa.text(f'CREATE SCHEMA "{schema}"'))
        _SchemaRouter.current = schema
        engine = pg_engine
    else:
        path = tmp_path / "audit-test.sqlite3"
        engine = sa.create_engine(f"sqlite+pysqlite:///{path.as_posix()}")

    with engine.begin() as conn:
        create_schema(conn)
    tenant = Tenant(org_id=uuid.uuid4(), site_id=uuid.uuid4())
    harness = DbHarness(engine=engine, backend=backend_name, schema=schema, tenant=tenant)
    try:
        yield harness
    finally:
        if schema is not None:
            _SchemaRouter.current = None
            with pg_engine.begin() as conn:
                conn.execute(sa.text(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE'))
        else:
            engine.dispose()


@pytest.fixture()
def seeded(db) -> DbHarness:
    """``db`` with a five-record chain already appended for its tenant."""
    with db.engine.begin() as conn:
        writer = db.writer(conn)
        for index in range(5):
            writer.append(
                org_id=db.tenant.org_id,
                site_id=db.tenant.site_id,
                actor=f"operator-{index:02d}@example.test",
                action="member.profile.update",
                resource_type="member",
                resource_id=f"member-{index:04d}",
                payload={"field": "display_name", "from": f"sample-{index}", "to": f"sample-{index + 1}"},
                created_by="system-test",
            )
    return db
