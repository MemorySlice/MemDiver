"""``consensus_runs`` / ``candidate_regions`` (v4 differential ledger) of :class:`ProjectDB`.

Mixed into :class:`memdiver.engine.project_db.ProjectDB`; the methods
were moved verbatim out of that class.
"""

from typing import Any, Callable, Dict, List, Optional, Sequence

from memdiver.core.service_errors import CapabilityError, ErrorCategory
from memdiver.engine._project_db_migration import _SchemaMixin
from memdiver.engine._project_db_rows import _json_array, _now_iso, _row_identity
from memdiver.engine._project_db_statements import (
    _INSERT_CANDIDATE,
    _INSERT_CANDIDATE_PK_ONLY,
    _INSERT_CONSENSUS_RUN,
)
from memdiver.engine._project_db_vocab import (
    _DEFAULT_INVARIANT_MAX,
    _DEFAULT_POINTER_MAX,
    _DEFAULT_STRUCTURAL_MAX,
    ALIGNMENT_FILE_OFFSET,
    ALIGNMENT_METHODS,
    BYTE_CLASSES,
    _require_nonempty,
    _validate_choice,
)


class _ConsensusMixin(_SchemaMixin):
    """Writers and Ibis reads of the v4 differential ledger.

    ``_candidate_payload_row`` stays defined on ``ProjectDB`` itself, because
    its body names the class ``ProjectDB``; the annotation below only declares
    it for the type checker.
    """

    _candidate_payload_row: Callable[..., List[Any]]

    # -- v4: the DIFFERENTIAL ledger (consensus + candidates) -------------

    @staticmethod
    def _consensus_identity(project_id: str, dump_paths: Sequence[str], *,
                            alignment_method: str, invariant_max: float,
                            structural_max: float, pointer_max: float) -> str:
        """Deterministic ``consensus_id`` for one N-dump comparison.

        THE NATURAL KEY IS "what was compared, and under what rules":

        * *project_id* — two projects may hold the same dump paths;
        * the ORDERED *dump_paths* — order is part of the input, not a
          presentation detail: the first source supplies
          ``ConsensusVector.reference_bytes``, so reordering the same files is
          a different comparison with a different reference;
        * *alignment_method* — the same files aligned by module offset and by
          raw file offset produce different, non-comparable variance vectors;
        * the three class boundaries — they decide the histogram outright.

        Re-running the same comparison therefore CORRECTS the stored row
        (:data:`_CONSENSUS_RUN_UPDATE_COLUMNS`); changing any input mints a new
        one, so a re-alignment never overwrites the result it should be
        compared against.

        INJECTIVITY. :func:`_row_identity` length-prefixes every part
        (``len:value``), and a length prefix cannot itself contain the ``:``
        that terminates it — so the concatenation decodes unambiguously
        whatever the values contain, and for a VARIABLE-LENGTH part list too.
        That matters here more than anywhere else in this module: the parts are
        DUMP PATHS, which routinely contain the separators a naive join would
        pick. Under a ``"|"`` join the two comparisons
        ``["/a", "/b|/c"]`` and ``["/a|/b", "/c"]`` — genuinely different dump
        sets — hash to the same id and the second silently overwrites the
        first. The explicit ``len(dump_paths)`` part is belt-and-braces: the
        encoding is already injective without it.

        Floats are rendered with :func:`repr`, which round-trips exactly in
        Python 3, so a threshold of ``200.0`` and one of ``200.0000001`` are
        different ids rather than the same one.
        """
        return _row_identity(
            project_id, alignment_method, str(len(dump_paths)),
            *[str(dp) for dp in dump_paths],
            repr(float(invariant_max)), repr(float(structural_max)),
            repr(float(pointer_max)),
        )

    @staticmethod
    def _candidate_identity(consensus_id: str, offset: int, length: int) -> str:
        """Deterministic ``candidate_id`` at the candidate grain.

        The grain is one row per ``(consensus_id, offset, length)`` — the same
        three columns as the ``candidate_region_unique`` index, deliberately:
        when the PK and the unique index disagree about the key, the PK never
        fires and the index silently collapses whole batches onto one row
        (measured on ``survival``: 63,481 submitted, six stored). Keeping them
        the same key makes that failure mode structurally impossible here.
        """
        return _row_identity(consensus_id, str(int(offset)), str(int(length)))

    def add_consensus_run(self, *, project_id: str = "",
                          dump_paths: Sequence[str] = (),
                          run_id: str = "",
                          alignment_method: str = ALIGNMENT_FILE_OFFSET,
                          bytes_compared: int = 0,
                          bytes_discarded: int = 0,
                          sizes_differed: bool = False,
                          alignment_warnings: Optional[Sequence[str]] = None,
                          invariant_max: float = _DEFAULT_INVARIANT_MAX,
                          structural_max: float = _DEFAULT_STRUCTURAL_MAX,
                          pointer_max: float = _DEFAULT_POINTER_MAX,
                          class_counts: Optional[Dict[str, int]] = None) -> str:
        """Record one N-dump comparison and return its ``consensus_id``.

        RETURNS THE ID, NOT A ROW COUNT, unlike the two batch writers. The
        count is always 1 and carries no information, while the id is the FK
        every :meth:`add_candidate_regions_batch` call needs; the same choice
        :meth:`create_project` and :meth:`start_run` make. ``""`` is the
        degrade-gracefully sentinel — an unavailable database writes nothing
        and says so by returning a falsy id, so a caller that goes on to write
        candidates under it gets an empty ``consensus_id`` and is REJECTED by
        that writer's guard rather than silently filing them under ``''``.

        *dump_paths* IS REQUIRED and must be non-empty. It is the load-bearing
        half of the identity, and an empty one is the same silent collapse
        ``survival.dump_path`` guards against: every comparison in a project
        sharing an alignment method and a boundary set would resolve to ONE
        ``consensus_id``, each run's histogram overwriting the last, with every
        call still returning a plausible-looking id.

        *alignment_method* comes from :data:`ALIGNMENT_METHODS` and defaults to
        the FALLBACK :data:`ALIGNMENT_FILE_OFFSET`, which is what
        ``engine.consensus._build_raw`` actually does today. Defaulting to the
        strongest method instead would have every pre-A1 producer claim an
        ASLR-aware alignment it never performed.

        *class_counts* is keyed by :data:`BYTE_CLASSES` name; unknown keys
        raise rather than being dropped, because a silently-dropped class turns
        a histogram into a smaller histogram that still looks complete.

        RE-RUN SAFE. ``consensus_id`` is derived from the comparison's identity
        (:meth:`_consensus_identity`), so re-running the same comparison
        UPDATES the observation columns (:data:`_CONSENSUS_RUN_UPDATE_COLUMNS`)
        of the one existing row. Wrapped in :meth:`_transaction` for the same
        reason the batch writers are — one statement is atomic on its own, but
        the wrapper is what keeps that true if a later change adds a second.
        """
        if not self._available:
            return ""
        _validate_choice(
            alignment_method, ALIGNMENT_METHODS,
            "consensus_runs.alignment_method",
            "project_db.unknown_alignment_method")
        paths = [str(dp) for dp in dump_paths]
        if not paths:
            raise CapabilityError(
                "add_consensus_run needs a non-empty dump_paths: the ordered"
                " dump set is what makes consensus_id unique, so without it"
                " every comparison in this project sharing an alignment method"
                " and a boundary set collapses onto one row and each run's"
                " histogram silently overwrites the last.",
                category=ErrorCategory.INVALID_INPUT,
                code="project_db.consensus_dump_paths_required",
            )
        counts = {str(k): int(v or 0) for k, v in (class_counts or {}).items()}
        for name in counts:
            _validate_choice(name, BYTE_CLASSES, "consensus_runs.class_counts key",
                             "project_db.unknown_byte_class")
        cid = self._consensus_identity(
            project_id, paths, alignment_method=alignment_method,
            invariant_max=invariant_max, structural_max=structural_max,
            pointer_max=pointer_max)
        values: List[Any] = [
            cid, project_id, run_id, _json_array(paths), len(paths),
            int(bytes_compared or 0), alignment_method,
            int(bytes_discarded or 0), bool(sizes_differed),
            _json_array(alignment_warnings),
            float(invariant_max), float(structural_max), float(pointer_max),
            counts.get("invariant", 0), counts.get("structural", 0),
            counts.get("pointer", 0), counts.get("key_candidate", 0),
            _now_iso(),
        ]
        with self._transaction():
            self._conn.execute(_INSERT_CONSENSUS_RUN, values)
        return cid

    def add_candidate_regions_batch(self, consensus_id: str,
                                    rows: Sequence[dict]) -> int:
        """Bulk insert the ranked candidates of one comparison.

        Each dict may carry any ``candidate_regions`` column except
        ``candidate_id`` / ``consensus_id`` / ``created_at``, which are
        supplied here. ``byte_class`` is REQUIRED and validated against
        :data:`BYTE_CLASSES` — the whole point of the differential workflow is
        that a candidate's class is what makes it interesting, and an
        unclassified row is a row no class filter can ever return.

        *consensus_id* IS REQUIRED and non-empty, for the reason
        ``survival.dump_path`` is: it is the scoping half of the candidate key,
        so an empty one merges every comparison's candidates into a single
        ``('', offset, length)`` namespace where the second comparison's rows
        overwrite the first's at every shared offset — accepted, counted in the
        return value, and gone.

        RE-RUN SAFE, and that is what makes A3's ranking landable as a producer
        change: re-writing the same batch with scores filled in UPDATES the
        stored rows (:data:`_CANDIDATE_UPDATE_COLUMNS`) instead of doubling
        them. ``COUNT(*) == COUNT(DISTINCT consensus_id, offset, length)`` holds
        across any number of re-runs.

        The whole batch is written inside one transaction, so a failure
        part-way leaves NO partial candidate list behind. Load-bearing, not
        defensive: DuckDB's ``executemany`` is not atomic on its own, and half
        a ranked list reads downstream as a whole one.

        Returns the number of rows SUBMITTED (0 when unavailable or empty) —
        not "rows newly inserted", since a correct re-run re-submits rows that
        already exist. Every submitted row is written, so the count cannot
        claim more than happened.
        """
        if not self._available or not rows:
            return 0
        cid = _require_nonempty(
            str(consensus_id or ""),
            where="candidate_regions.consensus_id",
            code="project_db.candidate_consensus_id_required",
            why="It is the scoping half of the candidate key, so rows written"
                " without one share a namespace across every comparison in the"
                " database and the later batch silently overwrites the earlier"
                " one at every shared offset.",
        )
        ts = _now_iso()
        payload = [self._candidate_payload_row(cid, r, ts=ts) for r in rows]
        stmt = (_INSERT_CANDIDATE_PK_ONLY
                if "candidate_region_unique" in self._degraded_indexes
                else _INSERT_CANDIDATE)
        with self._transaction():
            self._conn.executemany(stmt, payload)
        return len(payload)

    # -- v4: differential-ledger reads ------------------------------------

    def consensus_runs(self, *, project_id: Optional[str] = None,
                       consensus_id: Optional[str] = None,
                       run_id: Optional[str] = None,
                       alignment_method: Optional[str] = None,
                       limit: Optional[int] = None) -> List[dict]:
        """Recorded N-dump comparisons, newest last, ``[]`` when unavailable.

        Every filter is optional and ANDed. *alignment_method* is validated
        against :data:`ALIGNMENT_METHODS`: a typo would otherwise return an
        empty list, which reads exactly like "this project has no VA-aligned
        comparisons" — the answer a reader is most likely to act on.

        Columns are accessed as ``t["name"]`` rather than ``t.name`` because
        three of them (``rank``, ``offset``, ``length``) collide with Ibis
        ``Table`` members; bracket access is uniform and cannot silently
        resolve to a method.
        """
        if not self._available:
            return []
        if alignment_method is not None:
            _validate_choice(
                alignment_method, ALIGNMENT_METHODS,
                "consensus_runs.alignment_method",
                "project_db.unknown_alignment_method")
        t = self._ibis.table("consensus_runs")
        expr = t
        if project_id is not None:
            expr = expr.filter(t["project_id"] == project_id)
        if consensus_id is not None:
            expr = expr.filter(t["consensus_id"] == consensus_id)
        if run_id is not None:
            expr = expr.filter(t["run_id"] == run_id)
        if alignment_method is not None:
            expr = expr.filter(t["alignment_method"] == alignment_method)
        expr = expr.order_by(["created_at", "consensus_id"])
        if limit is not None:
            expr = expr.limit(int(limit))
        return expr.execute().to_dict("records")

    def candidate_regions(self, consensus_id: Optional[str] = None, *,
                          byte_class: Optional[str] = None,
                          max_rank: Optional[int] = None,
                          min_score: Optional[float] = None,
                          min_length: Optional[int] = None,
                          max_length: Optional[int] = None,
                          limit: Optional[int] = None) -> List[dict]:
        """Ranked candidates, BEST FIRST, ``[]`` when unavailable.

        *max_rank* keeps the top N: **rank 1 is the best candidate**, so the
        useful bound is an upper one. A "minimum rank" filter would keep the
        WORST candidates, which is why this parameter is not spelled that way.
        Use *min_score* for a quality floor. It also excludes the UNRANKED rows
        (``rank = 0``, the column default) — they are not part of any top N,
        and admitting them is the loudest version of the rank-0 trap.

        Ordering is ``(rank == 0, rank, offset)``. Rank 0 is the column default
        and means UNRANKED (item A3 owns the scores that fill it), so a plain
        ascending sort on ``rank`` would put every un-scored row ABOVE the best
        scored one. The leading boolean key sorts the unranked block last; the
        offset tiebreak keeps the order total, so two calls never disagree.
        """
        if not self._available:
            return []
        if byte_class is not None:
            _validate_choice(byte_class, BYTE_CLASSES,
                             "candidate_regions.byte_class",
                             "project_db.unknown_byte_class")
        t = self._ibis.table("candidate_regions")
        expr = t
        if consensus_id is not None:
            expr = expr.filter(t["consensus_id"] == consensus_id)
        if byte_class is not None:
            expr = expr.filter(t["byte_class"] == byte_class)
        if max_rank is not None:
            # `rank >= 1` is NOT redundant: 0 is the column default and means
            # UNRANKED, so a bare `rank <= max_rank` would return the whole
            # un-scored tail as though it were the top N — the same inversion
            # the sort order guards against, and a far quieter one, since the
            # rows it wrongly admits look like perfectly ordinary candidates.
            expr = expr.filter(
                (t["rank"] >= 1) & (t["rank"] <= int(max_rank)))
        if min_score is not None:
            expr = expr.filter(t["score"] >= float(min_score))
        if min_length is not None:
            expr = expr.filter(t["length"] >= int(min_length))
        if max_length is not None:
            expr = expr.filter(t["length"] <= int(max_length))
        expr = expr.order_by([t["rank"] == 0, t["rank"], t["offset"]])
        if limit is not None:
            expr = expr.limit(int(limit))
        return expr.execute().to_dict("records")

    def candidate_class_counts(self, consensus_id: str) -> Dict[str, int]:
        """``{byte_class: n}`` for one comparison, ``{}`` when unavailable.

        The aggregation runs INSIDE DuckDB, as :meth:`finding_counts` does: the
        differential workflow's whole value is a 1,800x reduction of an 11 MB
        dump, and pulling six thousand candidate rows into Python to length()
        them by class would spend the reduction on the way out.
        """
        if not self._available:
            return {}
        t = self._ibis.table("candidate_regions")
        f = t.filter(t["consensus_id"] == consensus_id)
        rows = (f.group_by("byte_class").agg(count=f.count())
                .execute().to_dict("records"))
        return {r["byte_class"]: int(r["count"]) for r in rows}
