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
        """Deterministic ``expected_id`` at the table's documented grain.

        The grain is ONE ROW PER (corpus run, secret_type), scoped to a sweep —
        so the key is built from the corpus-run axes, NOT from the
        ``analysis_runs`` uuid. Keying on that uuid would defeat the whole
        point: a re-run mints a fresh one, ``ON CONFLICT`` never fires, and the
        denominator doubles.

        A caller with a better corpus-run identity than the axes (the run
        directory, say) may pass ``run_key``; otherwise ALL FIVE axes that name
        a corpus run — library, library version, protocol version, scenario,
        run number — compose it.

        WARNING — a caller that omits the identity fields collapses every
        corpus run into ONE denominator row. The key is built from what the row
        carries, so a batch of rows that all leave ``library`` /
        ``protocol_version`` / ``library_version`` / ``scenario`` /
        ``run_number`` at their defaults resolves to a single ``expected_id``
        per ``secret_type``, and the ``ON CONFLICT`` then folds the whole batch
        into that one row. Pass the axes (or an explicit ``run_key``).

        ``library_version`` and ``scenario`` are in the key even though today's
        corpus makes ``(library, protocol_version, run_number)`` unique on its
        own. Both are COLUMNS ON THIS TABLE, so leaving them out of the key is a
        latent denominator collapse by a factor of #versions x #scenarios the
        day a second library build or a second scenario per protocol lands —
        and ``survival`` keys on the full dump path, so it would NOT collapse
        with it: the numerator and the denominator would then be counting
        different things.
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
        """Bulk insert the DENOMINATOR ledger: what the keylogs say should exist.

        One row per (corpus run, secret_type). Survival is a fraction, and its
        denominator is "the keylog declares this secret" — information that
        lives in ``keylog.csv``, not in the hit table. Materialising it here is
        what lets the corpus dashboard be a single DB read instead of a re-walk
        of thousands of keylog files.

        Each dict may carry any ``expected_secrets`` column except
        ``expected_id`` / ``run_id`` / ``created_at``, which are supplied here.
        A row may also carry ``run_key`` (identity only, not a column) and its
        own ``sweep_id``, overriding the batch-wide *sweep_id*.

        *sweep_id* IS REQUIRED (per row, after the batch-wide default is
        applied). It used to default to ``""``, which defeated the column's
        entire purpose: ``resolve_project_db()`` opens ONE global database
        file, so two sweeps over one corpus both wrote ``sweep_id = ''``, their
        denominator rows shared an ``expected_id``, and the SECOND sweep — the
        full-corpus publication run — lost every row to the FIRST, a five-run
        CI slice. An empty value is rejected rather than defaulted.

        RE-RUN SAFE. ``expected_id`` is derived from the row's identity, so
        re-running or resuming a sweep updates the same rows in place rather
        than adding new ones (see :data:`_EXPECTED_UPDATE_COLUMNS` for which
        columns a re-submit is allowed to correct). The whole batch is written
        inside one transaction: a failure part-way leaves the ledger as it was,
        rather than half a denominator that reads as a real one.

        Returns the number of rows SUBMITTED (0 when unavailable or empty). That
        is deliberately not "rows newly inserted" — rows already present are
        updated in place, and counting them as failures would make a correct
        resume look like an error.

        *dumps_in_run* / *keylog_status* on a row are what let a run with a
        complete keylog and zero dumps render as "no data, and here is why"
        instead of dropping out of the denominator entirely.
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
        """Bulk insert the OBSERVATION ledger at cell grain: (dump, secret_type).

        ``present`` is the whole point of this table:

        * ``present = TRUE``  — we looked and found the secret;
        * ``present = FALSE`` — we opened this dump, searched for this secret,
          and it was gone. This row is the POSITIVE RECORD of that absence;
        * **no row at all** — we never attempted this cell.

        ``findings`` cannot express that third state: it is an append-only hit
        table, so "scanned and the secret was zeroized" and "never opened this
        dump" are both simply the absence of a row. Never infer absence from a
        missing ``findings`` row — every un-scanned dump would then render as a
        confirmed absence, i.e. the dashboard would report zeroization where
        there is none.

        ``status`` says what happened and is the guard on that three-state
        reading (see :data:`SURVIVAL_STATUSES`):

        * ``searched``   — the only status that counts toward ``runs_attempted``.
          ``present`` MUST be non-NULL; a batch that omits it is REJECTED rather
          than written, because SQL NULL is excluded by both ``WHERE present``
          and ``WHERE NOT present`` and such a row would count as attempted
          while contributing to neither found nor absent;
        * ``unreadable`` — reached the dump, could not read it. ``present``
          stays NULL and the cell is NOT attempted;
        * ``error``      — the attempt itself failed. WRITES NO ROW; such rows
          are dropped from the batch and excluded from the return count.

        ``format_name`` / ``size_for_view`` record WHICH BYTE STREAM was
        searched, so an absence caused by a format (a region view or a VAS
        projection exposing a different subset of the process) is
        distinguishable from a secret that is genuinely gone.

        ``method`` may ONLY be :data:`METHOD_KEYLOG_SUBSTRING` — the corpus
        survival pass runs no decryption, so no row it writes may carry an
        evidential claim it did not earn. (That is also why this table has no
        ``confirmed_by`` column at all; :data:`SURVIVAL_FORBIDDEN_CONFIRMED_BY`
        guards ``findings.metadata['confirmed_by']``, which is a different
        thing.) It defaults to :data:`METHOD_KEYLOG_SUBSTRING` rather than to
        the empty string, so an omitted method states the truth instead of
        leaving the row unclassified.

        ``dump_path`` and ``sweep_id`` ARE BOTH REQUIRED on every row that is
        actually written (i.e. every row whose status is not ``error``). They
        used to default to ``""``, and that combination is how this writer could
        destroy a published result without raising or logging anything:

        * the PRIMARY KEY is built from ``unit_key or dump_path or dump_id``
          while the UNIQUE index is ``(sweep_id, dump_path, secret_type)``.
          Those are DIFFERENT KEYS. A caller supplying a distinct ``dump_id``
          (or ``unit_key``) but no ``dump_path`` gets a distinct PK per cell, so
          the PK never fires — and the unique index then collapses every one of
          those cells onto ``(sweep, '', secret_type)``. Measured on the real
          corpus shape (11,141 TLS1.3 dumps x 5 secret types + 7,776 TLS1.2 x 1
          = 63,481 cells): SIX rows survive, 63,475 are dropped, and the writer
          returns 63,481. There are no production callers yet, so tightening is
          free today and impossible once a sweep has run;
        * an empty ``sweep_id`` merges two sweeps over one corpus, and the
          second (the full-corpus publication run) loses to the first (a CI
          slice).

        RE-RUN SAFE, in both directions. ``survival_id`` is derived from the
        cell's identity, and the UNIQUE index on
        ``(sweep_id, dump_path, secret_type)`` catches the other direction —
        two unit keys resolving to the same dump — and is the arbiter this
        writer's ``ON CONFLICT`` names.

        A re-submitted cell UPDATES the stored observation
        (:data:`_SURVIVAL_UPDATE_COLUMNS`); it does not lose to it. Under the
        previous ``DO NOTHING`` a resume that CORRECTED a wrong reading —
        ``present = FALSE`` on the first pass, ``present = TRUE`` with four hits
        on the second — had the correction accepted, counted in the return
        value, and discarded. The identity and axis columns are never touched by
        the update, so a correction can only change WHAT WAS SEEN, never WHICH
        CELL it was seen in.

        The whole batch is written inside one transaction, so a failure part-way
        leaves no partial observation ledger behind. That wrapper is
        load-bearing, not defensive: DuckDB's ``executemany`` is NOT atomic on
        its own, and a batch whose second row fails to convert commits the first
        one. Returns the number of rows SUBMITTED after error rows are dropped —
        not "rows newly inserted", since a correct resume re-submits rows that
        already exist.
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
