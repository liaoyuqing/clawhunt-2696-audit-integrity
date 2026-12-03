"""Physical schema for the append-only audit log.  

Two backends are supported and both carry the same guards:

* ``postgresql`` - the deployment target (PostgreSQL 16);
* ``sqlite``     - the self-contained path used by CI fallback and by offline
  reproduction on a machine without a database server.

Guards installed on every backend:

* ``audit_log_no_update``  - BEFORE UPDATE, aborts (append-only);
* ``audit_log_no_delete``  - BEFORE DELETE, aborts (append-only, so the
  ``deleted_at`` soft-delete column can never be used to hide evidence);
* ``audit_log_chain_guard``- BEFORE INSERT, refuses an append whose
  ``chain_seq`` / ``prev_hash`` do not continue the tenant chain.

The hash digest itself is computed in Python (:mod:`audit.chain`) because
canonical JSON ordering is not reproducible inside a trigger; the trigger
enforces the *linkage*, the verifier re-derives the *digest*.
"""

from __future__ import annotations

import contextlib
import uuid
from typing import Iterator

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

from audit.chain import GENESIS_HASH

SUPPORTED_BACKENDS = ("postgresql", "sqlite")

metadata = sa.MetaData()

audit_log = sa.Table(
    "audit_log",
    metadata,
    sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
    sa.Column("org_id", sa.Uuid(as_uuid=True), nullable=False),
    sa.Column("site_id", sa.Uuid(as_uuid=True), nullable=False),
    sa.Column("chain_seq", sa.Integer(), nullable=False),
    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("created_by", sa.String(64), nullable=True),
    sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
    sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
    sa.Column("actor", sa.String(120), nullable=False),
    sa.Column("action", sa.String(64), nullable=False),
    sa.Column("resource_type", sa.String(64), nullable=False),
    sa.Column("resource_id", sa.String(64), nullable=False),
    sa.Column("payload", sa.JSON().with_variant(JSONB, "postgresql"), nullable=False),
    sa.Column("prev_hash", sa.String(64), nullable=False),
    sa.Column("record_hash", sa.String(64), nullable=False),
    sa.UniqueConstraint("org_id", "chain_seq", name="uq_audit_log_org_seq"),
)

INDEXES = (
    sa.Index("ix_audit_log_org_seq", audit_log.c.org_id, audit_log.c.chain_seq),
)


def _pg_function_ddl() -> str:
    genesis = GENESIS_HASH
    return f"""
CREATE OR REPLACE FUNCTION audit_log_forbid_mutation() RETURNS trigger AS $guard$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only: % is not permitted', TG_OP
        USING ERRCODE = '42501',
              HINT = 'append a compensating record instead of rewriting history';
END;
$guard$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION audit_log_enforce_chain() RETURNS trigger AS $guard$
DECLARE
    tail_seq  integer;
    tail_hash character varying(64);
BEGIN
    SELECT chain_seq, record_hash INTO tail_seq, tail_hash
      FROM audit_log WHERE org_id = NEW.org_id
     ORDER BY chain_seq DESC LIMIT 1;
    IF tail_seq IS NULL THEN
        IF NEW.chain_seq <> 0 OR NEW.prev_hash <> '{genesis}' THEN
            RAISE EXCEPTION 'audit chain for org % must start at seq 0 with the genesis digest', NEW.org_id
                USING ERRCODE = '23514';
        END IF;
    ELSE
        IF NEW.chain_seq <> tail_seq + 1 THEN
            RAISE EXCEPTION 'audit chain for org % expects seq % but got %', NEW.org_id, tail_seq + 1, NEW.chain_seq
                USING ERRCODE = '23514';
        END IF;
        IF NEW.prev_hash <> tail_hash THEN
            RAISE EXCEPTION 'audit chain for org % expects prev_hash % but got %', NEW.org_id, tail_hash, NEW.prev_hash
                USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$guard$ LANGUAGE plpgsql;
"""


PG_GUARDS = (
    _pg_function_ddl(),
    "CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log "
    "FOR EACH ROW EXECUTE FUNCTION audit_log_forbid_mutation()",
    "CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log "
    "FOR EACH ROW EXECUTE FUNCTION audit_log_forbid_mutation()",
    "CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log "
    "FOR EACH STATEMENT EXECUTE FUNCTION audit_log_forbid_mutation()",
    "CREATE TRIGGER audit_log_chain_guard BEFORE INSERT ON audit_log "
    "FOR EACH ROW EXECUTE FUNCTION audit_log_enforce_chain()",
)

SQLITE_GUARDS = (
    "CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log "
    "BEGIN SELECT RAISE(ABORT, 'audit_log is append-only: UPDATE is not permitted'); END",
    "CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log "
    "BEGIN SELECT RAISE(ABORT, 'audit_log is append-only: DELETE is not permitted'); END",
    """CREATE TRIGGER audit_log_chain_guard BEFORE INSERT ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit chain must start at seq 0 with the genesis digest')
     WHERE NOT EXISTS (SELECT 1 FROM audit_log WHERE org_id = NEW.org_id)
       AND (NEW.chain_seq <> 0 OR NEW.prev_hash <> '%s');
    SELECT RAISE(ABORT, 'audit chain seq is not dense')
     WHERE EXISTS (SELECT 1 FROM audit_log WHERE org_id = NEW.org_id)
       AND NEW.chain_seq <> (SELECT chain_seq + 1 FROM audit_log
                              WHERE org_id = NEW.org_id ORDER BY chain_seq DESC LIMIT 1);
    SELECT RAISE(ABORT, 'audit chain prev_hash does not match the tail')
     WHERE EXISTS (SELECT 1 FROM audit_log WHERE org_id = NEW.org_id)
       AND NEW.prev_hash <> (SELECT record_hash FROM audit_log
                              WHERE org_id = NEW.org_id ORDER BY chain_seq DESC LIMIT 1);
END""" % GENESIS_HASH,
)

GUARD_TRIGGER_NAMES = (
    "audit_log_no_update",
    "audit_log_no_delete",
    "audit_log_chain_guard",
)


def guard_ddl(backend: str) -> tuple[str, ...]:
    if backend == "postgresql":
        return PG_GUARDS
    if backend == "sqlite":
        return SQLITE_GUARDS
    raise ValueError(f"unsupported backend: {backend}")


def create_schema(conn: sa.Connection) -> None:
    """Create the table plus every guard trigger on ``conn``."""
    backend = conn.dialect.name
    metadata.create_all(conn)
    for statement in guard_ddl(backend):
        conn.execute(sa.text(statement))


def recreate_guards(conn: sa.Connection) -> None:
    """Idempotently re-install the guard triggers (used after a bypass drill)."""
    backend = conn.dialect.name
    for statement in guard_ddl(backend):
        if statement.lstrip().upper().startswith("CREATE TRIGGER"):
            conn.execute(sa.text(statement))


@contextlib.contextmanager
def guards_disabled(conn: sa.Connection) -> Iterator[None]:
    """Temporarily remove the guards, emulating an attacker with DDL rights.

    This is how the negative tests reproduce "someone edited the table with the
    application layer out of the loop": the guards are dropped/disabled, the
    row is rewritten, the guards come back, and the *verifier* has to notice.
    """
    backend = conn.dialect.name
    if backend == "postgresql":
        conn.execute(sa.text("ALTER TABLE audit_log DISABLE TRIGGER USER"))
        try:
            yield
        finally:
            conn.execute(sa.text("ALTER TABLE audit_log ENABLE TRIGGER USER"))
    elif backend == "sqlite":
        for name in GUARD_TRIGGER_NAMES:
            conn.execute(sa.text(f"DROP TRIGGER IF EXISTS {name}"))
        try:
            yield
        finally:
            recreate_guards(conn)
    else:
        raise ValueError(f"unsupported backend: {backend}")


def new_org_id() -> uuid.UUID:
    return uuid.uuid4()