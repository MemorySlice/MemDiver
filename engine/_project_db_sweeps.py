"""``sweeps`` / ``sweep_units`` (v3 sweep control plane) of :class:`ProjectDB`.

Mixed into :class:`memdiver.engine.project_db.ProjectDB`; the methods
were moved verbatim out of that class.
"""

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
    """Resume/watermark ledger: the documented MUTABLE exception."""

    # -- sweep control plane (the MUTABLE tables) -------------------------

    @staticmethod
    def _json_filter(value: object) -> str:
        """Render a sweep filter as a JSON array string (``''`` when unset).

        JSON, not a comma-joined string, because a library or version token
        containing the separator would otherwise re-parse into two filters — a
        sweep that silently covered a different slice than the one recorded.
        A string is passed through verbatim so a caller holding pre-rendered
        JSON is not double-encoded.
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
        """Open (or re-declare) a ``sweeps`` row and return its ``sweep_id``.

        THE FILTER SET IS THE LOAD-BEARING PART. A five-run CI slice and a
        2,600-run publication run write the same SHAPE of rows, and nothing
        downstream can tell them apart from the rows alone. *max_units* /
        *max_runs_per_library* / *library_filter* / *version_filter* are what
        stop a bounded slice being published as a full-corpus result; ``0`` and
        ``''`` mean "unbounded", matching an unfiltered sweep.

        The returned id is what every ledger row of this sweep must carry —
        :meth:`add_survival_batch` and :meth:`add_expected_secrets_batch` both
        REQUIRE a non-empty ``sweep_id``, because one global project DB file
        holds every sweep.

        IDEMPOTENT BY DESIGN: passing an existing *sweep_id* re-declares that
        sweep (its plan and status are refreshed, its ``created_at`` is not),
        which is what a resume does on startup. Omit *sweep_id* to mint one.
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
        """Validate a unit's natural key and return ``(sweep_id, unit_key, id)``.

        Shared by :meth:`record_sweep_unit_start` and
        :meth:`record_sweep_unit_done` so both resolve the SAME row: the
        ``sweep_unit_id`` is derived from the natural key, which is what lets a
        driver that crashed between claiming a unit and finishing it still
        record the outcome on the row it claimed.
        """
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
        """Claim one unit of *sweep_id* and return its ``sweep_unit_id``.

        Writes the unit's watermark row in the ``running`` state. Re-claiming a
        unit (a retry, or a resume that re-walks the plan) UPDATES that row
        rather than adding a second one — see
        :data:`_SWEEP_UNIT_START_UPDATE_COLUMNS` for what a re-claim is allowed
        to change. The result watermark is deliberately NOT among them: a retry
        that crashes before producing one must not erase the previous attempt's.

        *inputs_digest* / *digest_level* travel together on purpose. The level
        is part of the hashed payload, so switching it changes every digest at
        once; a resume comparing digests without comparing levels would read
        that as "everything changed" and silently re-sweep the whole corpus.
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
        """Close one unit of *sweep_id* and return its ``sweep_unit_id``.

        *status* must be a terminal :data:`SWEEP_UNIT_STATUSES` member.
        ``skipped`` is terminal too and is NOT coverage: it means "deliberately
        not swept", so a driver counting completed work must not add it to
        ``done``.

        *result_offset* / *result_bytes* are the watermark into the append-only
        results stream — where this unit's record starts and how long it is — so
        a resume can truncate a partial tail instead of re-reading everything.

        Upserts rather than UPDATEs, so a driver that crashed between claiming a
        unit and finishing it can still record the outcome; ``started_at`` and
        ``attempt`` are left to :meth:`record_sweep_unit_start`, keeping the
        finished attempt's duration and retry count readable.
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
        """Close a ``sweeps`` row with a terminal :data:`SWEEP_STATUSES` value.

        ``failed`` / ``cancelled`` are as important as ``completed``: a sweep
        left in ``running`` forever is indistinguishable from one still in
        flight, and a reader would treat its partial ledger as a finished one.
        """
        if not self._available:
            return
        _validate_choice(status, SWEEP_STATUSES, "sweeps.status",
                         "project_db.unknown_sweep_status")
        self._conn.execute(
            'UPDATE "sweeps" SET "status" = $1, "finished_at" = $2'
            ' WHERE "sweep_id" = $3',
            [status, _now_iso(), sweep_id])
