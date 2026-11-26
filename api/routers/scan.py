"""Run YARA rules and Volatility 3 plugins across captures and score their matches."""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from fastapi import APIRouter
from pydantic import BaseModel

# The producer's own defaults, imported rather than re-literalled so this
# route's advertised cap and budget cannot drift from the values the library,
# the CLI and the MCP tool apply.
from memdiver.app.tools_pipeline import (
    DEFAULT_INCLUDE_HITS,
    DEFAULT_INCLUDE_MATCHES,
    VOL3_MAX_HITS,
    VOL3_MODE_AUTO,
    VOL3_SUBPROC_TIMEOUT_S,
)
from memdiver.engine.detector_metrics import DEFAULT_TOLERANCE_BYTES
from memdiver.engine.yara_scan import DEFAULT_MAX_MATCHES, DEFAULT_TIMEOUT_S

logger = logging.getLogger("memdiver.api.routers.scan")

router = APIRouter()


class ScanYaraRequest(BaseModel):
    """Supply captures and one set of YARA rules.

    Use inline source or rule paths. A null match cap leaves the
    scan uncapped. Set ``include_matches`` to false to omit match
    details from the response while keeping counts and flags.
    """

    dump_paths: List[str]
    rule_source: Optional[str] = None
    rule_paths: Optional[List[str]] = None
    view: Optional[str] = None
    max_matches: Optional[int] = DEFAULT_MAX_MATCHES
    timeout_s: int = DEFAULT_TIMEOUT_S
    overlap_bytes: int = 0
    include_matches: bool = DEFAULT_INCLUDE_MATCHES


@router.post("/yara")
def scan_yara(body: ScanYaraRequest):
    """Scan the capture set and report matching evidence and coverage.

    A clean verdict requires a complete zero-match scan and no
    degraded scan rows. Incomplete or unscanned results leave absence
    unresolved.
    """
    from memdiver.app.tools_pipeline import scan_yara_rule

    return scan_yara_rule(
        dump_paths=body.dump_paths,
        rule_source=body.rule_source,
        rule_paths=body.rule_paths,
        view=body.view,
        max_matches=body.max_matches,
        timeout_s=body.timeout_s,
        overlap_bytes=body.overlap_bytes,
        include_matches=body.include_matches,
    )


class ScoreDetectorRequest(BaseModel):
    """Supply matches and truth intervals for one dump or a list of per-dump rows."""

    matches: Optional[List[Dict[str, Any]]] = None
    truths: Optional[List[Dict[str, Any]]] = None
    detector: Optional[str] = None
    dump: Optional[str] = None
    truth_sources: Optional[List[str]] = None
    rows: Optional[List[Dict[str, Any]]] = None
    tolerance_bytes: int = DEFAULT_TOLERANCE_BYTES


@router.post("/score")
def score_detector(body: ScoreDetectorRequest):
    """Compare detector matches with known truth intervals.

    Read the verdict before using the metrics. A missing truth set
    produces a null report. A no-matches verdict records zero matches
    against available truth.
    """
    from memdiver.app.tools_pipeline import score_detector_matches

    return score_detector_matches(
        matches=body.matches,
        truths=body.truths,
        detector=body.detector,
        dump=body.dump,
        truth_sources=body.truth_sources,
        rows=body.rows,
        tolerance_bytes=body.tolerance_bytes,
    )


class VerifyPluginRequest(BaseModel):
    """Supply one plugin by source or path and the captures to check.

    An explicit launcher takes priority over environment settings.
    A supplied PID is passed to the plugin. Check the result for
    whether process scoping was established.
    """

    dump_paths: List[str]
    plugin_source: Optional[str] = None
    plugin_path: Optional[str] = None
    mode: str = VOL3_MODE_AUTO
    view: Optional[str] = None
    expected_offset: Optional[int] = None
    key_hex: Optional[str] = None
    pid: Optional[int] = None
    vol_bin: Optional[str] = None
    vol_python: Optional[str] = None
    timeout_s: int = VOL3_SUBPROC_TIMEOUT_S
    max_hits: int = VOL3_MAX_HITS
    include_hits: bool = DEFAULT_INCLUDE_HITS


@router.post("/verify-plugin")
def verify_plugin(body: VerifyPluginRequest):
    """Run the supplied plugin and report which runtime and framework responded.

    Check the verdict and per-capture coverage before interpreting
    absence. Use in-process mode for Memory Slice inputs.
    """
    from memdiver.app.tools_pipeline import verify_vol3_plugin

    return verify_vol3_plugin(
        dump_paths=body.dump_paths,
        plugin_source=body.plugin_source,
        plugin_path=body.plugin_path,
        mode=body.mode,
        view=body.view,
        expected_offset=body.expected_offset,
        key_hex=body.key_hex,
        pid=body.pid,
        vol_bin=body.vol_bin,
        vol_python=body.vol_python,
        timeout_s=body.timeout_s,
        max_hits=body.max_hits,
        include_hits=body.include_hits,
    )
