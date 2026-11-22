"""``ground_truth`` proof ledger and report persistence of :class:`ProjectDB`.

Mixed into :class:`memdiver.engine.project_db.ProjectDB`; the methods
were moved verbatim out of that class.
"""

from typing import Optional, Sequence

from memdiver.engine._project_db_core import _CoreLedgerMixin
from memdiver.engine._project_db_rows import (
    _confirmed_by,
    _finding_row_from_hit,
    _now_iso,
    _row_identity,
)
from memdiver.engine._project_db_statements import _INSERT_GROUND_TRUTH
from memdiver.engine._project_db_vocab import (
    METHOD_BRUTE_FORCE,
    METHOD_ORACLE,
    SURVIVAL_FORBIDDEN_CONFIRMED_BY,
    _validate_method,
)


class _GroundTruthMixin(_CoreLedgerMixin):
    """Whole-report persistence plus the deduped ``ground_truth`` writers."""

    def persist_report(self, result: Optional[dict],
                       persist_ground_truth_labels: bool = True) -> None:
        """Persist a serialized AnalysisResult dict with transaction wrapping.

        When *persist_ground_truth_labels* is True, each confirmed hit (those
        with ``verified``/``confirmed`` set) is additionally recorded in the
        ``ground_truth`` table as a first-class label.

        Why the default is now ``True``
        -------------------------------
        The ``ground_truth`` table is the Phase-1 W5 proof ledger and the
        ``verified`` layer of the survival matrix. Left opt-in with no caller
        ever setting the flag, it is permanently EMPTY in production — the
        ledger exists but never records anything.

        The risk of the flip is near zero because only hits that already carry
        ``verified`` / ``confirmed`` are written, and that is populated solely by
        the ``verify_decryption`` path. On the ordinary analysis path (no
        verifier) the flip therefore adds exactly ZERO rows. The parameter is
        kept so a caller can still opt out explicitly.
        """
        if not self._available or result is None:
            return
        with self._transaction():
            for lib in result.get("libraries", []):
                library = lib.get("library", "unknown")
                protocol_version = lib.get("protocol_version", "")
                # FROZEN name format. `tests/test_project_db.py` pins
                # `projects[0]["name"] == "openssl_13"`, and downstream readers
                # (and existing project files) depend on it. The axes now also
                # live in dedicated columns; do NOT "fix" the name.
                name = f"{library}_{protocol_version}"
                phase = lib.get("phase", "")
                canonical_phase = lib.get("canonical_phase", "") or ""
                library_version = lib.get("library_version", "unknown")
                scenario = lib.get("scenario", "") or ""
                pid = self.create_project(
                    name, library=library, protocol_version=protocol_version,
                    library_version=library_version, scenario=scenario,
                    protocol=lib.get("protocol", "") or "",
                    version_axis=lib.get("version_axis", "protocol_version"),
                )
                rid = self.start_run(
                    pid, config={"phase": phase},
                    phase=phase, canonical_phase=canonical_phase,
                    library=library, protocol_version=protocol_version,
                    library_version=library_version, scenario=scenario,
                )
                hits = lib.get("hits", [])
                self.add_findings_batch(rid, [_finding_row_from_hit(h) for h in hits])
                if persist_ground_truth_labels:
                    confirmed = [h for h in hits if h.get("verified") or h.get("confirmed")]
                    self.persist_ground_truth(
                        rid, confirmed,
                        library=library,
                        version=protocol_version,
                        library_version=library_version,
                        scenario=scenario,
                        phase=phase,
                        canonical_phase=canonical_phase,
                    )
                self.finish_run(rid)

    @staticmethod
    def _ground_truth_identity(hit: dict, *, dump_id: str = "",
                               dump_path: str = "") -> str:
        """Deterministic ``gt_id`` at the table's grain.

        A ground-truth label IS the claim "this secret sits at this offset in
        this dump, confirmed this way". Two rows agreeing on all of that are
        the same label, not two pieces of evidence, so the identity is exactly
        those parts — and re-recording it is a no-op rather than a second row
        in the denominator every recall figure divides by.

        WHAT IS DELIBERATELY EXCLUDED, and why:

        * ``run_id`` — the ``analysis_runs`` uuid. It is freshly minted on
          every re-run, so including it would make ``ON CONFLICT`` inert and
          restore the exact double-count this fixes (the same trap
          :meth:`_expected_identity` documents). The first run's id is the one
          that stays on the row.
        * the corpus axes — ``library`` / ``scenario`` / ``phase`` and friends
          are DESCRIPTIONS of the dump the label already names by path, not
          independent identity. Folding them in would let a caller that
          resolved one axis differently file the same proof twice.

        The dump is keyed by its PATH in preference to ``dump_id``, for the
        same reason ``run_id`` is excluded: ``dumps.dump_id`` is a per-insert
        uuid, and the path is what is stable across re-runs. ``dump_id`` is the
        fallback for a caller that has no path.
        """
        dump_key = (str(hit.get("dump_path", dump_path) or "")
                    or str(hit.get("dump_id", dump_id) or ""))
        return _row_identity(
            dump_key,
            str(hit.get("offset")),
            str(hit.get("length")),
            str(hit.get("value_hex") or ""),
            str(_confirmed_by(hit) or ""),
            str(hit.get("secret_type", "") or ""),
        )

    def persist_ground_truth(self, run_id: str, hits: Sequence[dict],
                             *, library: str = "", version: str = "",
                             library_version: str = "unknown",
                             scenario: str = "", phase: str = "",
                             canonical_phase: str = "", dump_id: str = "",
                             dump_path: str = "", run_number: int = 0,
                             method: str = "") -> None:
        """Record confirmed key locations as first-class ground-truth labels.

        Inserts one ``ground_truth`` row per hit. No-op when DuckDB is absent
        or *hits* is empty. ``confirmed_by`` falls back to ``"verifier"`` when a
        hit is verified but carries no explicit label.

        The axis keyword arguments are per-call defaults; a hit dict carrying
        its own ``phase`` / ``canonical_phase`` / ``dump_id`` / ``dump_path`` /
        ``run_number`` / ``method`` wins, so a caller may mix runs in one batch.
        ``dump_path`` gained its per-call default last, so every axis column can
        now be stamped for a whole batch without rewriting each hit dict.

        ``method`` — the per-call default and any per-hit override — must be in
        :data:`METHODS`. The whole batch is validated before the first row is
        built, and the empty default stays legal (it means "unclassified", which
        is what every pre-v3 row holds).

        The secret bytes are written to BOTH ``key_hex`` and ``value_hex``.
        ``key_hex`` is the historical (mis-named) column and is kept verbatim
        for ``list_ground_truth`` consumers and the Phase-1 W5 ledger contract;
        ``value_hex`` is the correctly-named duplicate to read going forward.
        """
        if not self._available or not hits:
            return
        _validate_method(method, where="ground_truth.method")
        for h in hits:
            _validate_method(h.get("method", "") or "",
                             where="ground_truth.method")
        ts = _now_iso()
        rows = []
        for h in hits:
            value_hex = h.get("value_hex")
            rows.append([
                self._ground_truth_identity(h, dump_id=dump_id,
                                            dump_path=dump_path),
                run_id, h.get("offset"), h.get("length"),
                value_hex, h.get("secret_type", ""), h.get("cipher"),
                _confirmed_by(h), library, version, ts,
                h.get("phase", phase) or "",
                h.get("canonical_phase", canonical_phase) or "",
                h.get("dump_id", dump_id) or "",
                str(h.get("dump_path", dump_path) or ""),
                h.get("library_version", library_version) or "unknown",
                h.get("scenario", scenario) or "",
                int(h.get("run_number", run_number) or 0),
                h.get("method", method) or "",
                value_hex or "",
            ])
        self._conn.executemany(_INSERT_GROUND_TRUTH, rows)

    def record_ground_truth_run(self, hits: Sequence[dict], *, confirmed_by: str,
                                project_name: str = "oracle-run",
                                library: str = "", version: str = "",
                                library_version: str = "unknown",
                                scenario: str = "", run_number: int = 0,
                                phase: str = "", canonical_phase: str = "",
                                dump_id: str = "", dump_path: str = "") -> str:
        """File oracle/pcap-confirmed brute-force hits as ground-truth labels.

        The brute-force path owns confirmed hits but no project/run context, so
        this convenience wrapper creates a fresh project + run, normalizes the
        brute-force hit shape (``key_hex``) onto the ground_truth schema
        (``value_hex``), stamps every row with *confirmed_by*, and closes the
        run. Returns the run_id, or ``""`` when the DB is unavailable or there
        are no hits.

        The corpus axes — *library*, *version* (the PROTOCOL version, keeping
        the historical parameter name the ``ground_truth.version`` column uses),
        *library_version*, *scenario*, *run_number*, *phase*,
        *canonical_phase*, *dump_id*, *dump_path* — say what the analysed dump
        is an instance of. They are stamped on all three rows this writes (the
        project, the analysis run, and every ground_truth label), so the proof
        ledger can be sliced by axis without any reader re-deriving one from a
        path. Each keeps its historical default, so an ad-hoc dump that
        resolves to no axes still writes a usable row.

        ``method`` is deliberately NOT a parameter: it is derived from
        *confirmed_by* below, which is what keeps every row this writes inside
        the closed :data:`METHODS` vocabulary.
        """
        if not self._available or not hits:
            return ""
        pid = self.create_project(
            project_name, library=library, protocol_version=version,
            library_version=library_version, scenario=scenario,
        )
        rid = self.start_run(
            pid, dump_id, config={"source": confirmed_by},
            phase=phase, canonical_phase=canonical_phase,
            run_number=run_number, library=library,
            protocol_version=version, library_version=library_version,
            scenario=scenario,
        )
        rows = [
            {
                "offset": h.get("offset"),
                "length": h.get("length"),
                "value_hex": h.get("value_hex") or h.get("key_hex"),
                "secret_type": h.get("secret_type", ""),
                "cipher": h.get("cipher"),
                "confirmed_by": confirmed_by,
                "verified": True,
            }
            for h in hits
        ]
        # An oracle/pcap label is the strongest evidence class; anything else
        # reaching this wrapper came from the unproven brute-force candidate
        # path. Mapping it here keeps `method` inside the closed vocabulary
        # without the caller having to know about it.
        method = (METHOD_ORACLE if confirmed_by in SURVIVAL_FORBIDDEN_CONFIRMED_BY
                  else METHOD_BRUTE_FORCE)
        self.persist_ground_truth(
            rid, rows, library=library, version=version,
            library_version=library_version, scenario=scenario,
            phase=phase, canonical_phase=canonical_phase,
            dump_id=dump_id, dump_path=dump_path, run_number=run_number,
            method=method,
        )
        self.finish_run(rid)
        return rid
