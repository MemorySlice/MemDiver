"""Store and query projects, capture files, analysis runs, and findings."""

import json
from pathlib import Path
from typing import List, Optional, Sequence

from memdiver.engine._project_db_migration import _SchemaMixin
from memdiver.engine._project_db_rows import _new_id, _now_iso
from memdiver.engine._project_db_statements import (
    _INSERT_DUMP,
    _INSERT_FINDING,
    _INSERT_PROJECT,
    _INSERT_RUN,
)
from memdiver.engine._project_db_vocab import _validate_method


class _CoreLedgerMixin(_SchemaMixin):
    """Write core ledger records and query them through Ibis."""

    # -- write (append-only) ---------------------------------------------

    def create_project(self, name: str, description: str = "", *,
                       library: str = "", protocol_version: str = "",
                       library_version: str = "unknown",
                       version_axis: str = "protocol_version",
                       scenario: str = "", protocol: str = "") -> str:
        """Insert a project and return its ID.

        Store the name as supplied and keep each corpus axis in its own
        column. Callers that derive the name from library and protocol
        version use the historical underscore separator.
        """
        if not self._available: return ""
        pid = _new_id()
        self._conn.execute(_INSERT_PROJECT,
                           [pid, name, _now_iso(), description,
                            library, protocol_version, library_version,
                            version_axis, scenario, protocol])
        return pid

    def add_dump(self, project_id: str, file_path: Path, file_type: str, *,
                 phase: str = "", canonical_phase: str = "",
                 run_number: int = 0, library: str = "",
                 run_id: str = "") -> str:
        """Register one dump file under *project_id* and return its ``dump_id``.

        *run_id* links the dump to the ``analysis_runs`` row that scanned it, so
        a finding's dump is reachable without joining on paths.
        """
        if not self._available: return ""
        did, p = _new_id(), Path(file_path)
        size = p.stat().st_size if p.exists() else 0
        self._conn.execute(_INSERT_DUMP,
                           [did, project_id, str(file_path), file_type, size, _now_iso(), "{}",
                            phase, canonical_phase, int(run_number), library, run_id])
        return did

    def start_run(self, project_id: str, dump_id: Optional[str] = None,
                  config: Optional[dict] = None, *,
                  phase: str = "", canonical_phase: str = "",
                  run_number: int = 0, library: str = "",
                  protocol_version: str = "", library_version: str = "unknown",
                  scenario: str = "", run_dir: str = "",
                  keylog_path: str = "", pcap_path: str = "") -> str:
        """Insert a running analysis invocation and return its ID.

        Supply run number and sidecar paths when the invocation covers a
        single corpus run. The phase column and the caller's configuration
        are stored separately.
        """
        if not self._available: return ""
        rid = _new_id()
        self._conn.execute(_INSERT_RUN,
                           [rid, project_id, dump_id or "", _now_iso(), None, "running",
                            json.dumps(config or {}),
                            phase, canonical_phase, int(run_number), library,
                            protocol_version, library_version, scenario,
                            str(run_dir), str(keylog_path), str(pcap_path)])
        return rid

    def finish_run(self, run_id: str, status: str = "completed") -> None:
        if not self._available: return
        self._conn.execute("UPDATE analysis_runs SET status=$1, finished_at=$2 WHERE run_id=$3",
                           [status, _now_iso(), run_id])

    def add_finding(self, run_id: str, finding_type: str,
                    offset: Optional[int] = None, length: Optional[int] = None,
                    value_hex: Optional[str] = None,
                    value_text: Optional[str] = None,
                    confidence: float = 1.0,
                    metadata: Optional[dict] = None, *,
                    secret_type: str = "", kind: str = "secret",
                    method: str = "", dump_path: str = "",
                    phase: str = "", canonical_phase: str = "",
                    library: str = "", verified: Optional[bool] = None,
                    run_number: int = 0) -> str:
        """Append a finding and return its ID.

        Use *run_id* for the analysis invocation and *run_number* for the
        corpus run. A nonempty *method* must be registered. An empty method
        leaves the finding unclassified.
        """
        if not self._available: return ""
        _validate_method(method, where="findings.method")
        fid = _new_id()
        self._conn.execute(_INSERT_FINDING,
                           [fid, run_id, finding_type, offset, length, value_hex,
                            value_text, confidence, json.dumps(metadata or {}), _now_iso(),
                            secret_type, kind, method, str(dump_path),
                            phase, canonical_phase, library, verified,
                            int(run_number or 0)])
        return fid

    def add_findings_batch(self, run_id: str, findings: Sequence[dict]) -> int:
        """Insert findings in bulk and return their count.

        Check all method values before inserting rows. Omitted fields use
        the batch defaults.
        """
        if not self._available or not findings:
            return 0
        for f in findings:
            _validate_method(f.get("method", ""), where="findings.method")
        ts = _now_iso()
        rows = [
            [_new_id(), run_id, f.get("finding_type", ""), f.get("offset"),
             f.get("length"), f.get("value_hex"), f.get("value_text"),
             f.get("confidence", 1.0), json.dumps(f.get("metadata", {})), ts,
             f.get("secret_type", ""), f.get("kind", "secret"),
             f.get("method", ""), str(f.get("dump_path", "") or ""),
             f.get("phase", ""), f.get("canonical_phase", ""),
             f.get("library", ""), f.get("verified"),
             int(f.get("run_number", 0) or 0)]
            for f in findings
        ]
        self._conn.executemany(_INSERT_FINDING, rows)
        return len(rows)

    # -- read (Ibis) -----------------------------------------------------

    def get_project(self, project_id: str) -> Optional[dict]:
        if not self._available:
            return None
        t = self._ibis.table("projects")
        rows = t.filter(t.project_id == project_id).execute().to_dict("records")
        return rows[0] if rows else None

    def list_projects(self) -> List[dict]:
        if not self._available:
            return []
        return self._ibis.table("projects").order_by("created_at").execute().to_dict("records")

    def query_findings(self, run_id: str,
                       finding_type: Optional[str] = None) -> List[dict]:
        if not self._available:
            return []
        t = self._ibis.table("findings")
        expr = t.filter(t.run_id == run_id)
        if finding_type is not None:
            expr = expr.filter(t.finding_type == finding_type)
        return expr.order_by("created_at").execute().to_dict("records")

    def project_timeline(self, project_id: str) -> List[dict]:
        if not self._available:
            return []
        t = self._ibis.table("analysis_runs")
        return t.filter(t.project_id == project_id).order_by("started_at").execute().to_dict("records")

    def list_ground_truth(self, run_id: Optional[str] = None) -> List[dict]:
        """Return ground-truth key labels, optionally filtered by *run_id*."""
        if not self._available:
            return []
        t = self._ibis.table("ground_truth")
        expr = t if run_id is None else t.filter(t.run_id == run_id)
        return expr.order_by("created_at").execute().to_dict("records")

    def finding_counts(self, run_id: str) -> dict:
        if not self._available:
            return {}
        t = self._ibis.table("findings")
        f = t.filter(t.run_id == run_id)
        rows = f.group_by("finding_type").agg(count=f.count()).execute().to_dict("records")
        return {r["finding_type"]: r["count"] for r in rows}
