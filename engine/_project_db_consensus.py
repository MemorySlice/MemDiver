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
        """Identify the comparison by project, ordered files, alignment, and thresholds.

        A change to any of these inputs gets a new ID. The file order
        matters because the first source supplies the reference bytes.
        """
        return _row_identity(
            project_id, alignment_method, str(len(dump_paths)),
            *[str(dp) for dp in dump_paths],
            repr(float(invariant_max)), repr(float(structural_max)),
            repr(float(pointer_max)),
        )

    @staticmethod
    def _candidate_identity(consensus_id: str, offset: int, length: int) -> str:
        """Identify the candidate by comparison ID, offset, and length."""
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
        """Record a comparison and return its ID.

        Supply the ordered dump paths and the alignment method used.
        The method defaults to file-offset alignment. Use known byte
        classes as the histogram keys. Repeating a comparison updates
        its observations. An unavailable database returns an empty ID.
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
        """Write candidate regions for one comparison in one transaction.

        Supply a nonempty comparison ID and a recognized byte class
        for each row. Repeating a row can update its rank and score.
        Return the submitted count, including updates, or zero when
        the database is unavailable or the batch is empty.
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
        """Return recorded comparisons by creation timestamp and ID.

        Apply all supplied filters and then the limit. An unavailable
        database returns an empty list.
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
        """List ranked candidates first, followed by unranked candidates.

        Rank 1 is best. ``max_rank`` keeps positive ranks up to that
        bound. ``min_score`` filters by score, and the length bounds are
        inclusive. Within a rank, sort by offset.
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
