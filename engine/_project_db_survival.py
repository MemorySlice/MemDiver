"""``expected_secrets`` / ``survival`` ledgers of :class:`ProjectDB`.

Mixed into :class:`memdiver.engine.project_db.ProjectDB`; the methods
were moved verbatim out of that class.
"""

from typing import Any, List, Optional, Sequence

from memdiver.core.service_errors import CapabilityError, ErrorCategory
from memdiver.engine._project_db_migration import _SchemaMixin
from memdiver.engine._project_db_rows import _now_iso, _row_identity
from memdiver.engine._project_db_statements import (
    _INSERT_EXPECTED,
    _INSERT_SURVIVAL,
    _INSERT_SURVIVAL_PK_ONLY,
)
from memdiver.engine._project_db_vocab import (
    METHOD_KEYLOG_SUBSTRING,
    SURVIVAL_STATUS_ERROR,
    SURVIVAL_STATUS_SEARCHED,
    SURVIVAL_STATUSES,
    _require_nonempty,
    _validate_choice,
    _validate_method,
)


class _SurvivalMixin(_SchemaMixin):
    """Denominator (``expected_secrets``) and observation (``survival``) writers."""

    @staticmethod
    def _expected_identity(sweep_id: str, row: dict) -> str:
        """Build an expected-secret ID from the sweep, corpus run, and secret type.

        Supply a stable ``run_key`` or the library, library version, protocol
        version, scenario, and run number. Rows with the same run identity
        and secret type can update each other on a repeat submission.
        """
        run_key = str(row.get("run_key") or _row_identity(
            str(row.get("library", "")),
            str(row.get("library_version", "unknown")),
            str(row.get("protocol_version", "")),
            str(row.get("scenario", "")),
            str(int(row.get("run_number", 0) or 0)),
        ))
        return _row_identity(sweep_id, run_key, str(row.get("secret_type", "")))

    def add_expected_secrets_batch(self, run_id: str, rows: Sequence[dict], *,
                                   sweep_id: str = "") -> int:
        """Record the secrets a sweep expects to find.

        Each row needs a sweep ID, supplied on the row or as the batch
        default. Use a stable corpus run identity and secret type. The
        batch updates matching rows in one transaction.

        Return the number of submitted rows, including updates. Return
        zero when the database is unavailable or the batch is empty.
        Keep ``dumps_in_run`` and ``keylog_status`` even for a run with no
        captured dumps.
        """
        if not self._available or not rows:
            return 0
        ts = _now_iso()
        payload = []
        for r in rows:
            row_sweep = _require_nonempty(
                str(r.get("sweep_id", sweep_id) or ""),
                where="expected_secrets.sweep_id",
                code="project_db.sweep_id_required",
                why="One global project DB holds every sweep, so rows written"
                    " without a sweep_id share an expected_id across sweeps and"
                    " the later sweep silently overwrites the earlier one.",
            )
            payload.append(
                [self._expected_identity(row_sweep, r),
                 run_id, r.get("library", ""), r.get("protocol_version", ""),
                 r.get("library_version", "unknown"),
                 r.get("version_axis", "protocol_version"),
                 r.get("protocol", ""), r.get("scenario", ""),
                 int(r.get("run_number", 0) or 0), r.get("secret_type", ""),
                 r.get("identifier_hex", ""), int(r.get("secret_len", 0) or 0),
                 str(r.get("keylog_path", "") or ""), ts,
                 row_sweep,
                 int(r.get("dumps_in_run", 0) or 0),
                 str(r.get("keylog_status", "") or "")])
        with self._transaction():
            self._conn.executemany(_INSERT_EXPECTED, payload)
        return len(payload)

    @staticmethod
    def _survival_payload_row(run_id: str, r: dict, *, sweep_id: str,
                              ts: str) -> Optional[List[Any]]:
        """Validate one submitted survival dict and render it in schema order.

        Returns ``None`` for a :data:`SURVIVAL_STATUS_ERROR` row, which writes
        NO ROW at all — an errored attempt is not an observation, and recording
        one would let a crash masquerade as evidence. Every other rejection
        raises :class:`core.service_errors.CapabilityError`; see
        :meth:`add_survival_batch` for why each guard is there. Validation is
        split out so the batch writer stays a loop over rows plus one
        transaction.
        """
        status = _validate_choice(
            str(r.get("status") or SURVIVAL_STATUS_SEARCHED),
            SURVIVAL_STATUSES, "survival.status",
            "project_db.unknown_survival_status")
        if status == SURVIVAL_STATUS_ERROR:
            return None
        present = r.get("present")
        if status == SURVIVAL_STATUS_SEARCHED and present is None:
            raise CapabilityError(
                "survival row for " + repr(r.get("secret_type", ""))
                + " has status 'searched' but no 'present' value; a NULL"
                " present counts as attempted while matching neither"
                " WHERE present nor WHERE NOT present. Use status"
                " 'unreadable' when the dump could not be read.",
                category=ErrorCategory.INVALID_INPUT,
                code="project_db.survival_present_required",
            )
        method = str(r.get("method") or METHOD_KEYLOG_SUBSTRING)
        _validate_method(method, allowed=(METHOD_KEYLOG_SUBSTRING,),
                         where="survival.method")
        row_sweep = _require_nonempty(
            str(r.get("sweep_id", sweep_id) or ""),
            where="survival.sweep_id",
            code="project_db.sweep_id_required",
            why="One global project DB holds every sweep, so rows written"
                " without a sweep_id merge two sweeps of the same dump and"
                " the later sweep silently overwrites the earlier one.",
        )
        dump_path = _require_nonempty(
            str(r.get("dump_path", "") or ""),
            where="survival.dump_path",
            code="project_db.survival_dump_path_required",
            why="The unique index is (sweep_id, dump_path, secret_type)"
                " while the primary key is built from"
                " unit_key/dump_path/dump_id, so an empty dump_path lets"
                " every cell get a distinct PK and then collapses them all"
                " onto one indexed row — the whole batch is accepted and"
                " counted, and all but the first row is discarded.",
        )
        cell_key = str(r.get("unit_key") or dump_path or r.get("dump_id", ""))
        return [
            _row_identity(row_sweep, cell_key, str(r.get("secret_type", ""))),
            run_id, r.get("dump_id", ""), r.get("library", ""),
            r.get("protocol_version", ""), r.get("library_version", "unknown"),
            r.get("scenario", ""), int(r.get("run_number", 0) or 0),
            r.get("phase", ""), r.get("canonical_phase", ""),
            r.get("secret_type", ""), present,
            r.get("first_offset"), int(r.get("hit_count", 0) or 0),
            method, dump_path, ts,
            row_sweep, status,
            str(r.get("format_name", "") or ""),
            int(r.get("size_for_view", 0) or 0),
        ]

    def add_survival_batch(self, run_id: str, rows: Sequence[dict], *,
                           sweep_id: str = "") -> int:
        """Record one search result per dump and secret type within a sweep.

        A ``searched`` result requires ``present``. True means the search
        found the secret bytes. False means it found no match in the
        searched byte stream. Use ``unreadable`` for a read failure and
        leave ``present`` unset. Rows with status ``error`` are skipped.

        Supply ``dump_path`` and ``sweep_id`` for each row to write. The
        method must be ``keylog_substring``, which is also the default.
        Record the searched format and view size when available.

        The batch writes in one transaction and can update observations
        on repeat submission. Cell uniqueness depends on the
        ``survival_cell_unique`` index. Return the row count after
        skipping error rows, including updates.
        """
        if not self._available or not rows:
            return 0
        ts = _now_iso()
        payload: List[List[Any]] = []
        for r in rows:
            values = self._survival_payload_row(run_id, r, sweep_id=sweep_id,
                                                ts=ts)
            if values is not None:
                payload.append(values)
        if not payload:
            return 0
        stmt = (_INSERT_SURVIVAL_PK_ONLY
                if "survival_cell_unique" in self._degraded_indexes
                else _INSERT_SURVIVAL)
        with self._transaction():
            self._conn.executemany(stmt, payload)
        return len(payload)
