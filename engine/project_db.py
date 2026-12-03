"""ProjectDB - DuckDB + Ibis persistent analysis database.

Schema shape, and why it has the tables it has
----------------------------------------------
``findings`` is an APPEND-ONLY HIT table. In it, "we scanned this dump for
``CLIENT_RANDOM`` and it was gone" and "we never opened this dump" are BOTH
simply the absence of a row, and no number of extra columns can separate them.
A three-state survival cell (found / looked-and-absent / not-applicable) needs a
POSITIVE RECORD OF THE ATTEMPT, which is what ``survival`` is for. Likewise the
denominator — "the keylog says this secret exists" — lives in ``keylog.csv``,
not in any hit; materialising it in ``expected_secrets`` is what keeps the
corpus dashboard a DB read instead of a re-walk of thousands of keylog files.

So the v2 schema is:

``projects`` / ``dumps`` / ``analysis_runs`` / ``findings`` / ``ground_truth``
    The v1 tables, each widened with the corpus axes (library, protocol and
    library version, scenario, run number, phase) that the analysis engine
    already knew but used to discard on the way to disk.
``expected_secrets``
    Denominator ledger: one row per (corpus run, secret_type) the keylog
    declares.
``survival``
    Observation ledger at cell grain: one row per (dump, secret_type) actually
    looked at, with a three-state reading of ``present`` (see
    :meth:`ProjectDB.add_survival_batch`).
``schema_meta``
    Single ``schema_version`` row driving the forward migration in
    :meth:`ProjectDB.open`.

v3 adds the SWEEP CONTROL PLANE and closes three silent-miscount holes:

``sweeps`` / ``sweep_units``
    The resume/watermark ledger for a corpus sweep. ``sweeps`` records WHICH
    slice of the corpus a sweep covered (the filter set), so a bounded CI run
    can never be published as a full-corpus result; ``sweep_units`` records the
    per-unit watermark. Unlike the findings tables these two are MUTABLE — a
    unit row is UPDATEd as it moves through its states.
``survival.status`` / ``survival.present``
    ``status`` separates "searched" from "opened it and could not read it", so a
    missing ``present`` can no longer write SQL NULL — a value that both
    ``WHERE present`` and ``WHERE NOT present`` exclude, i.e. a row that counts
    as attempted but as neither found nor absent.
``survival.format_name`` / ``survival.size_for_view``
    Which byte stream was actually searched, so a ``✗`` caused by a format (a
    VAS projection or a region view) is distinguishable from a real absence.
``expected_secrets.dumps_in_run`` / ``expected_secrets.keylog_status``
    A corpus run with a complete keylog but zero dumps renders as "no data WITH
    A REASON" instead of vanishing from the denominator.

v4 adds the DIFFERENTIAL LEDGER — the tool's core multi-dump workflow, which
until now persisted NOTHING:

``consensus_runs``
    One row per N-dump comparison: which dumps (ordered), how they were put
    into correspondence (``alignment_method`` plus its provenance), the class
    boundaries actually in force, and the resulting four-class byte histogram.
    The thresholds and the alignment method are ON THE ROW because a class
    histogram without them is uninterpretable — the same dumps under a
    different boundary set, or a flat-offset fallback instead of a VA
    alignment, produce a different and non-comparable result.
``candidate_regions``
    One row per ranked candidate under a ``consensus_runs`` row: offset,
    length, ``byte_class``, mean variance, mean entropy, ``rank`` and the score
    components that produced it. Ranked candidates were previously loose
    ``.npy`` / ``.json`` files plus a 30-minute in-process dict that died with
    the server, so a result could not be re-read, compared or cited.
"""

import datetime
import json
import logging
import os
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from memdiver.core.install_hints import BASE_INSTALL_HINT
from memdiver.core.service_errors import CapabilityError, ErrorCategory
from memdiver.core.variance import ByteClass
from memdiver.msl.hashing import hash_bytes
from memdiver.engine._project_db_consensus import _ConsensusMixin
from memdiver.engine._project_db_ground_truth import _GroundTruthMixin
from memdiver.engine._project_db_survival import _SurvivalMixin
from memdiver.engine._project_db_sweeps import _SweepMixin

# Re-exported: these names were all defined in this module before it was
# split into the ``_project_db_*`` modules, and callers import them from here.
from memdiver.engine._project_db_rows import (
    _confirmed_by,
    _finding_row_from_hit,
    _json_array,
    _new_id,
    _now_iso,
    _row_identity,
)
from memdiver.engine._project_db_schema import (
    _ADDED_COLUMNS,
    _all_columns,
    _create_index_sql,
    _create_table_sql,
    _insert_sql,
    _quote_ident,
    _SCHEMA_INDEX_SQL,
    _SCHEMA_INDEXES,
    _SCHEMA_SQL,
    _SCHEMA_VERSION,
    _TABLE_COLUMNS,
    _V1_COLUMNS,
    _V2_TABLES,
)
from memdiver.engine._project_db_statements import (
    _CANDIDATE_UPDATE_COLUMNS,
    _CONSENSUS_RUN_UPDATE_COLUMNS,
    _EXPECTED_UPDATE_COLUMNS,
    _INSERT_CANDIDATE,
    _INSERT_CANDIDATE_PK_ONLY,
    _INSERT_CONSENSUS_RUN,
    _INSERT_DUMP,
    _INSERT_EXPECTED,
    _INSERT_FINDING,
    _INSERT_GROUND_TRUTH,
    _INSERT_PROJECT,
    _INSERT_RUN,
    _INSERT_SCHEMA_META,
    _INSERT_SURVIVAL,
    _INSERT_SURVIVAL_PK_ONLY,
    _SURVIVAL_UPDATE_COLUMNS,
    _SWEEP_UNIT_DONE_UPDATE_COLUMNS,
    _SWEEP_UNIT_START_UPDATE_COLUMNS,
    _SWEEP_UPDATE_COLUMNS,
    _UPSERT_SWEEP,
    _UPSERT_SWEEP_UNIT_DONE,
    _UPSERT_SWEEP_UNIT_START,
)
from memdiver.engine._project_db_vocab import (
    ALIGNMENT_FILE_OFFSET,
    ALIGNMENT_METHODS,
    ALIGNMENT_MODULE_OFFSET,
    ALIGNMENT_VIRTUAL_ADDRESS,
    BYTE_CLASSES,
    _DEFAULT_INVARIANT_MAX,
    _DEFAULT_POINTER_MAX,
    _DEFAULT_STRUCTURAL_MAX,
    METHOD_BRUTE_FORCE,
    METHOD_CONSENSUS_SEARCH,
    METHOD_KEYLOG_SUBSTRING,
    METHOD_ORACLE,
    METHODS,
    _require_nonempty,
    SURVIVAL_FORBIDDEN_CONFIRMED_BY,
    SURVIVAL_STATUS_ERROR,
    SURVIVAL_STATUS_SEARCHED,
    SURVIVAL_STATUS_UNREADABLE,
    SURVIVAL_STATUSES,
    SWEEP_STATUSES,
    SWEEP_UNIT_STATUSES,
    _validate_choice,
    _validate_method,
)


logger = logging.getLogger("memdiver.engine.project_db")

try:
    import duckdb
    import ibis
    HAS_DUCKDB = True
except ImportError:
    HAS_DUCKDB = False


def check_deps() -> Dict[str, object]:
    """Return availability flags and installed versions for DuckDB and Ibis.

    The probe requires both imports to succeed. When both are available,
    the result includes ``duckdb_version`` and ``ibis_version`` strings.
    """
    deps: Dict[str, object] = {"duckdb": HAS_DUCKDB, "ibis": HAS_DUCKDB}
    if HAS_DUCKDB:
        deps["duckdb_version"] = duckdb.__version__
        deps["ibis_version"] = ibis.__version__
    deps["ready"] = bool(deps["duckdb"]) and bool(deps["ibis"])
    return deps

def default_db_path() -> Path:
    """Return ``project.duckdb`` in the configured MemDiver data directory."""
    from memdiver.core.constants import memdiver_home
    return memdiver_home() / "project.duckdb"

def install_hint() -> str:
    """Return a user-friendly install command string.

    DuckDB + Ibis are base dependencies, so a missing one is a broken
    environment rather than an un-installed extra; point at the repair.
    """
    return BASE_INSTALL_HINT


class ProjectDB(_GroundTruthMixin, _SurvivalMixin, _ConsensusMixin,
                _SweepMixin):
    """Store project results in DuckDB and query them with Ibis.

    Findings append to the database. Sweep state and selected ledgers
    update existing rows on a repeat run. An unavailable DuckDB or Ibis
    import disables the database connection.
    """

    def __init__(self, db_path: Path):
        self._db_path = Path(db_path)
        self._conn: Any = None
        self._ibis: Any = None
        self._available = False
        #: Names of the :data:`_SCHEMA_INDEXES` entries that could NOT be
        #: built on this database. See :meth:`degraded_indexes`.
        self._degraded_indexes: Tuple[str, ...] = ()

    def open(self) -> None:
        """Connect, create any missing tables, then migrate the schema forward.

        The order matters: ``CREATE TABLE IF NOT EXISTS`` first (so a brand-new
        database is born at :data:`_SCHEMA_VERSION` with the full column set),
        then the recorded version decides whether a pre-existing database still
        needs the later versions' columns appended.
        """
        if not HAS_DUCKDB:
            logger.warning("DuckDB not installed — ProjectDB disabled"); return
        self._conn = duckdb.connect(str(self._db_path))
        for ddl in _SCHEMA_SQL: self._conn.execute(ddl)
        self._migrate()
        self._ensure_indexes()
        self._ibis = ibis.duckdb.from_connection(self._conn)
        self._available = True

    def save_notebook_result(self, name, payload):
        """Append one complete notebook save to the project database."""
        import json
        from uuid import uuid4

        result_id = str(uuid4())
        self._conn.execute(
            "INSERT INTO notebook_results VALUES (?, ?, current_timestamp, ?)",
            [result_id, name, json.dumps(payload, allow_nan=False)],
        )
        return result_id

    def list_notebook_results(self):
        return self._conn.execute(
            "SELECT id, name, CAST(created_at AS VARCHAR) FROM notebook_results ORDER BY created_at DESC"
        ).fetchall()

    def load_notebook_result(self, result_id):
        import json

        row = self._conn.execute(
            "SELECT payload FROM notebook_results WHERE id = ?", [result_id]
        ).fetchone()
        if row is None:
            raise ValueError("Saved notebook result no longer exists.")
        payload = json.loads(row[0])
        if payload.get("version") != 1:
            raise ValueError("Unsupported notebook save version.")
        return payload

    def close(self) -> None:
        if self._conn is not None: self._conn.close(); self._conn = None
        self._ibis = None; self._available = False

    def __enter__(self): self.open(); return self
    def __exit__(self, *args): self.close()

    # Kept here rather than in ``_ConsensusMixin``: the body names the class
    # ``ProjectDB``, which only this module defines.
    @staticmethod
    def _candidate_payload_row(consensus_id: str, r: dict,
                               *, ts: str) -> List[Any]:
        """Validate one submitted candidate dict and render it in schema order.

        Split out of :meth:`add_candidate_regions_batch` so the writer stays a
        loop plus one transaction, matching :meth:`_survival_payload_row`.
        Unlike that one it never returns ``None``: a candidate has no
        equivalent of ``status = 'error'`` — every submitted region IS an
        observation.
        """
        byte_class = _validate_choice(
            str(r.get("byte_class", "") or ""), BYTE_CLASSES,
            "candidate_regions.byte_class",
            "project_db.unknown_byte_class")
        offset = int(r.get("offset", 0) or 0)
        length = int(r.get("length", 0) or 0)
        return [
            ProjectDB._candidate_identity(consensus_id, offset, length),
            consensus_id, offset, length, byte_class,
            float(r.get("mean_variance", 0.0) or 0.0),
            float(r.get("mean_entropy", 0.0) or 0.0),
            int(r.get("rank", 0) or 0),
            float(r.get("score", 0.0) or 0.0),
            float(r.get("score_class_weight", 0.0) or 0.0),
            float(r.get("score_variance_component", 0.0) or 0.0),
            float(r.get("score_entropy_component", 0.0) or 0.0),
            float(r.get("score_length_component", 0.0) or 0.0),
            ts,
        ]
