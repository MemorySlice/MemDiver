"""Store sweep plans and unit progress in the project database."""

import json
from typing import Tuple

from memdiver.engine._project_db_migration import _SchemaMixin
from memdiver.engine._project_db_rows import _new_id, _now_iso, _row_identity
from memdiver.engine._project_db_statements import (
    _UPSERT_SWEEP,
    _UPSERT_SWEEP_UNIT_DONE,
    _UPSERT_SWEEP_UNIT_START,
)
from memdiver.engine._project_db_vocab import (
    SWEEP_STATUSES,
    SWEEP_UNIT_STATUSES,
    _require_nonempty,
    _validate_choice,
)


class _SweepMixin(_SchemaMixin):
    """Read and update sweep and sweep unit records."""

    # -- sweep control plane (the MUTABLE tables) -------------------------

    @staticmethod
    def _json_filter(value: object) -> str:
        """Encode a sweep filter as a JSON array.

        Return an empty string for an unset filter. Pass a string through so
        callers can supply a serialized filter.
        """
        if value is None or value == "" or value == ():
            return ""
        if isinstance(value, str):
            return value
        return json.dumps(list(value))  # type: ignore[call-overload]

    def start_sweep(self, *, sweep_id: str = "", corpus_id: str = "",
                    corpus_label: str = "", config_digest: str = "",
                    max_units: int = 0, max_runs_per_library: int = 0,
                    library_filter: object = "", version_filter: object = "",
                    units_planned: int = 0,
                    status: str = "running") -> str:
        """Create or update a sweep and return its ID.

        Omit *sweep_id* to allocate an ID. Reusing an ID refreshes the plan
        and status while preserving creation time. Keep limits and filters
        with the plan so a bounded result can be identified later.
        """
        if not self._available:
            return ""
        _validate_choice(status, SWEEP_STATUSES, "sweeps.status",
                         "project_db.unknown_sweep_status")
        sid = str(sweep_id or "") or _new_id()
        ts = _now_iso()
        self._conn.execute(_UPSERT_SWEEP, [
            sid, str(corpus_id or ""), str(corpus_label or ""),
            str(config_digest or ""), int(max_units or 0),
            int(max_runs_per_library or 0),
            self._json_filter(library_filter), self._json_filter(version_filter),
            status, int(units_planned or 0), ts, ts, "",
        ])
        return sid

    @staticmethod
    def _sweep_unit_identity(sweep_id: str, unit_key: str) -> Tuple[str, str, str]:
        """Validate the sweep and unit keys and derive their stable record ID."""
        sid = _require_nonempty(
            str(sweep_id or ""), where="sweep_units.sweep_id",
            code="project_db.sweep_id_required",
            why="A unit row that names no sweep cannot be resumed against one.")
        key = _require_nonempty(
            str(unit_key or ""), where="sweep_units.unit_key",
            code="project_db.sweep_unit_key_required",
            why="unit_key is the natural key of the watermark; empty ones all"
                " collapse onto a single row per sweep.")
        return sid, key, _row_identity(sid, key)

    def record_sweep_unit_start(self, sweep_id: str, unit_key: str, *,
                                inputs_digest: str = "", digest_level: str = "",
                                attempt: int = 1,
                                status: str = "running") -> str:
        """Record the start of a sweep unit and return its ID.

        A retry updates the existing record and keeps any prior result
        position. Keep the input digest and digest level together for
        resume checks.
        """
        if not self._available:
            return ""
        _validate_choice(status, SWEEP_UNIT_STATUSES, "sweep_units.status",
                         "project_db.unknown_sweep_unit_status")
        sid, key, uid = self._sweep_unit_identity(sweep_id, unit_key)
        ts = _now_iso()
        self._conn.execute(_UPSERT_SWEEP_UNIT_START, [
            uid, sid, key, status, str(inputs_digest or ""),
            str(digest_level or ""), 0, 0, int(attempt or 0), ts, ts, "",
        ])
        return uid

    def record_sweep_unit_done(self, sweep_id: str, unit_key: str, *,
                               status: str = "done", result_offset: int = 0,
                               result_bytes: int = 0) -> str:
        """Record a sweep unit outcome and return its ID.

        Supply the result offset and byte count to locate its entry in the
        results stream. A skipped unit adds no search coverage. If the unit
        already exists, keep its recorded start time and attempt count.
        """
        if not self._available:
            return ""
        _validate_choice(status, SWEEP_UNIT_STATUSES, "sweep_units.status",
                         "project_db.unknown_sweep_unit_status")
        sid, key, uid = self._sweep_unit_identity(sweep_id, unit_key)
        ts = _now_iso()
        self._conn.execute(_UPSERT_SWEEP_UNIT_DONE, [
            uid, sid, key, status, "", "",
            int(result_offset or 0), int(result_bytes or 0), 0, ts, "", ts,
        ])
        return uid

    def finish_sweep(self, sweep_id: str, status: str = "completed") -> None:
        """Set a sweep status and record its finish time."""
        if not self._available:
            return
        _validate_choice(status, SWEEP_STATUSES, "sweeps.status",
                         "project_db.unknown_sweep_status")
        self._conn.execute(
            'UPDATE "sweeps" SET "status" = $1, "finished_at" = $2'
            ' WHERE "sweep_id" = $3',
            [status, _now_iso(), sweep_id])
