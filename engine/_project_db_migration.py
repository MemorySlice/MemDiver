"""Index, schema-migration and transaction plumbing of :class:`ProjectDB`.

Mixed into :class:`memdiver.engine.project_db.ProjectDB`; the methods
were moved verbatim out of that class.
"""

import logging
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, List, Tuple

from memdiver.engine._project_db_schema import (
    _ADDED_COLUMNS,
    _SCHEMA_INDEX_SQL,
    _SCHEMA_INDEXES,
    _SCHEMA_VERSION,
    _quote_ident,
)
from memdiver.engine._project_db_statements import _INSERT_SCHEMA_META

logger = logging.getLogger("memdiver.engine.project_db")


class _SchemaMixin:
    """Connection-level plumbing every other ``ProjectDB`` mixin builds on.

    The annotations below only DECLARE, for the type checker, the instance
    state :meth:`ProjectDB.__init__` creates; they define no class attribute.
    """

    _db_path: Path
    _conn: Any
    _ibis: Any
    _available: bool
    _degraded_indexes: Tuple[str, ...]

    def _ensure_indexes(self) -> None:
        """Create the :data:`_SCHEMA_INDEXES` uniqueness indexes.

        Runs AFTER :meth:`_migrate` because an index may reference a column that
        migration has just added (``survival.sweep_id``).

        A failure is warned about and swallowed rather than raised. The one way
        this fails is a pre-existing database that ALREADY holds the duplicate
        rows this index exists to prevent — precisely the database whose owner
        must not be locked out of their own project file. De-duplicating it here
        would mean deleting the user's rows to satisfy a constraint they never
        asked for; that is their call to make, so the warning names the table.

        BUT the swallow is not free, and a log line is not enough of a signal.
        A database that opened without ``survival_cell_unique`` runs WITHOUT THE
        UNIQUENESS GUARANTEE: every ``ON CONFLICT`` on that arbiter degrades,
        the same (dump, secret_type) can then hold two contradictory rows
        (``present = [TRUE, FALSE]``), and the condition is self-perpetuating —
        once one duplicate pair exists the index can never build again. The one
        WARNING at :meth:`open` is the only trace in the whole process
        lifetime, and nothing downstream can branch on a log record. So the
        names are also recorded in :attr:`_degraded_indexes` (read it via
        :meth:`degraded_indexes`) for a sweep driver to refuse to publish on.
        """
        degraded: List[str] = []
        for sql, (name, table, _cols) in zip(_SCHEMA_INDEX_SQL, _SCHEMA_INDEXES):
            try:
                self._conn.execute(sql)
            except Exception as exc:
                degraded.append(name)
                logger.warning(
                    "project DB %s: could not create unique index %s on %s (%s)"
                    " — the table probably already holds duplicate rows;"
                    " de-duplicate it to get re-run-safe inserts."
                    " degraded_indexes() now reports %s: results written to"
                    " this database are NOT deduplicated and must not be"
                    " published as a corpus result",
                    self._db_path, name, table, exc, name,
                )
        self._degraded_indexes = tuple(degraded)

    def degraded_indexes(self) -> Tuple[str, ...]:
        """Names of the uniqueness indexes this database is running WITHOUT.

        Empty on a healthy database. A NON-EMPTY result means the on-disk
        uniqueness guarantee those indexes provide is absent, so re-running or
        resuming a sweep against this file can write duplicate — and mutually
        contradictory — ledger rows that no ``ON CONFLICT`` will catch.

        A sweep driver should treat a non-empty result as "do not publish": the
        counts behind the fractions are unreliable even though the fractions
        themselves still satisfy ``found <= attempted <= expected``. This is a
        programmatic accessor rather than a log line precisely because the
        failure is silent, one-shot at :meth:`open`, and otherwise invisible for
        the rest of the process lifetime.
        """
        return self._degraded_indexes

    # -- schema migration -------------------------------------------------

    def _migrate(self) -> None:
        """Bring an existing database up to :data:`_SCHEMA_VERSION`.

        A database written by a NEWER MemDiver is left alone with a warning
        rather than refused: the added columns are all nullable/defaulted, so an
        older reader still works, and crashing would lock the user out of their
        own project file.
        """
        stored = self._read_schema_version()
        if stored > _SCHEMA_VERSION:
            logger.warning(
                "project DB %s was written by a newer MemDiver "
                "(schema v%d > v%d); continuing read/write with the older "
                "schema — newer columns are ignored, not dropped",
                self._db_path, stored, _SCHEMA_VERSION,
            )
            return
        if stored < _SCHEMA_VERSION:
            self._ensure_columns()
        self._set_schema_version(_SCHEMA_VERSION)

    def _read_schema_version(self) -> int:
        """Recorded schema version, or ``1`` for a pre-``schema_meta`` database.

        Drains the result with ``fetchall()`` rather than ``fetchone()``: this
        connection is shared with ibis, and DuckDB 2.0 refuses any further work
        on a connection that still holds an unfinished result
        (``ResourceInUseException``), so a half-read result here would break the
        first ibis read after :meth:`open`.
        """
        rows = self._conn.execute(
            'SELECT "value" FROM "schema_meta" WHERE "key" = $1',
            ["schema_version"],
        ).fetchall()
        row = rows[0] if rows else None
        if not row or row[0] is None:
            return 1
        try:
            return int(row[0])
        except (TypeError, ValueError):
            logger.warning("unreadable schema_version %r; assuming v1", row[0])
            return 1

    def _set_schema_version(self, version: int) -> None:
        """Upsert ``schema_meta.schema_version`` (delete + insert, no ON CONFLICT)."""
        self._conn.execute(
            'DELETE FROM "schema_meta" WHERE "key" = $1', ["schema_version"])
        self._conn.execute(_INSERT_SCHEMA_META, ["schema_version", str(version)])

    def _ensure_columns(self) -> None:
        """Append any :data:`_ADDED_COLUMNS` this database is missing.

        Probes ``duckdb_columns()`` and emits ``ALTER TABLE ... ADD COLUMN``
        only for genuinely absent columns, rather than relying on
        ``ADD COLUMN IF NOT EXISTS`` — that clause is not available on every
        DuckDB in our supported range (``duckdb>=1.0.0``), and the probe also
        gives the migration test something to assert against.

        Every identifier interpolated here comes from the frozen literals in
        :data:`_ADDED_COLUMNS`; no caller data is involved, so there is no
        injection surface.
        """
        for table, columns in _ADDED_COLUMNS.items():
            existing = {
                r[0] for r in self._conn.execute(
                    "SELECT column_name FROM duckdb_columns() "
                    "WHERE table_name = $1", [table],
                ).fetchall()
            }
            for name, ddl in columns:
                if name in existing:
                    continue
                self._conn.execute(" ".join([
                    "ALTER", "TABLE", _quote_ident(table),
                    "ADD", "COLUMN", _quote_ident(name), ddl,
                ]))
                logger.info("project DB migration: %s.%s added", table, name)

    @contextmanager
    def _transaction(self) -> Iterator[None]:
        """Run the wrapped writes inside one DuckDB transaction.

        LOAD-BEARING, not defensive. DuckDB's ``executemany`` is NOT atomic on
        its own: measured on duckdb 1.5.2, a batch whose second row fails to
        convert raises and LEAVES THE FIRST ROW COMMITTED. Half a denominator —
        or half an observation ledger — reads downstream as a real one, so the
        rollback is what keeps a failed batch from being published as a result.
        """
        self._conn.execute("BEGIN TRANSACTION")
        try:
            yield
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise
