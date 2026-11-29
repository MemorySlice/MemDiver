"""Write analysis reports and render their presentation text."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING, List, Optional

from memdiver.presentation.reports import (
    auto_floor_report_lines,
    candidate_report_md,
    nsweep_headline,
    nsweep_markdown,
    nsweep_plotly_html,
    run_warning_lines,
)

if TYPE_CHECKING:  # pragma: no cover - typing only
    from memdiver.engine.auto_floor import AutoFloorResult
    from memdiver.engine.candidate_stats import PhaseAResult
    from memdiver.engine.nsweep import NSweepResult


# ─────────────────────────────────────────────────────────────────────
# n-sweep
# ─────────────────────────────────────────────────────────────────────
def write_nsweep_artifacts(
    result: "NSweepResult",
    output_dir: Path,
    *,
    headline: Optional[str] = None,
) -> dict:
    """Write the JSON, Markdown, and HTML sample-count reports.

    Use *headline* when supplied. Otherwise derive it from
    the result. Return the paths of the three files.
    """
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    if headline is None:
        headline = nsweep_headline(result)

    data = result.to_dict()
    report = {
        "total_dumps": data["total_dumps"],
        "first_hit_n": data["first_hit_n"],
        "first_hit_offset": data["first_hit_offset"],
        "headline": headline,
        "points": data["points"],
    }
    # Additive: present only when escalation was requested/reached, matching the
    # legacy ``to_dict`` ordering so the default report stays byte-identical.
    if "escalation" in data:
        report["escalation"] = data["escalation"]
    for key in ("verdict", "inconclusive_reason", "oracle_health"):
        if key in data:  # a sweep refused by the oracle self-test
            report[key] = data[key]

    json_path = output_dir / "report.json"
    html_path = output_dir / "report.html"
    md_path = output_dir / "report.md"
    json_path.write_text(json.dumps(report, indent=2))
    html_path.write_text(nsweep_plotly_html(result))
    md_path.write_text(nsweep_markdown(result, plot_href="report.html"))
    return {"json": json_path, "html": html_path, "md": md_path}


# ─────────────────────────────────────────────────────────────────────
# auto-floor
# ─────────────────────────────────────────────────────────────────────
def write_auto_floor_artifacts(result: "AutoFloorResult", output_dir: Path) -> dict:
    """Write verdict.json + report.md. Returns paths written."""
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    vjson = output_dir / "verdict.json"
    vjson.write_text(json.dumps(result.to_dict(), indent=2))

    # Markdown line assembly lives in the presentation layer; the file IO
    # (join + trailing newline + write) stays here.
    lines = auto_floor_report_lines(result)
    md_path = output_dir / "report.md"
    md_path.write_text("\n".join(lines) + "\n")
    return {"verdict_json": str(vjson), "report_md": str(md_path)}


def append_run_warnings(report_md: Path, warnings: List[dict]) -> bool:
    """Append the run's verdict warnings to an existing ``report.md``; True if written."""
    lines = run_warning_lines(warnings)
    if not lines or not Path(report_md).is_file():
        return False
    with Path(report_md).open("a", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    return True


# ─────────────────────────────────────────────────────────────────────
# candidate-stats (Phase A experiment)
# ─────────────────────────────────────────────────────────────────────
def render_candidate_report(result: "PhaseAResult") -> str:
    """Render the Phase-A experiment markdown report."""
    return candidate_report_md(result)
