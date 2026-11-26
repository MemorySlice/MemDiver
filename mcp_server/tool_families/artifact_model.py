"""Register MCP tools for pointer references, layout proposals, and artifact models."""

import json
from typing import Any, Dict, List, Optional

from memdiver.app import tools_semantic

from .. import tools_xref
from ._context import ToolContext


def register(mcp, ctx: ToolContext) -> None:
    """Register the artifact analysis tools with the current session."""
    _session = ctx.session

    @mcp.tool()
    def xref_pointers(
        dump_path: str, target_va: int, span_before: int = 0,
        span_after: int = 1, word_size: int = 8, alignment: int = 8,
        max_refs: int = 1000, exclude_target: bool = False,
    ) -> str:
        """Find captured words whose values fall in a target address range.

        The target starts at ``target_va - span_before`` and ends before
        ``target_va + span_after``. Each row gives the holder address and
        the matching value's offset into the target range. Check coverage
        and truncation before treating the result as a full scan.
        """
        return json.dumps(tools_xref.xref_pointers_result(
            _session, dump_path=dump_path, target_va=target_va,
            span_before=span_before, span_after=span_after,
            word_size=word_size, alignment=alignment, max_refs=max_refs,
            exclude_target=exclude_target).payload)

    @mcp.tool()
    def propose_layout(
        needles: Optional[Dict[str, str]] = None,
        anchors: Optional[List[Dict[str, Any]]] = None,
        occurrence: int = 0,
        delta_start: int = -2048,
        length: int = 6144,
        anchor_length: Optional[int] = None,
        related: Optional[Dict[str, Dict[str, str]]] = None,
        pointer_quorum: Optional[int] = None,
        heap: bool = True,
        mixed_ok: bool = False,
        case_dir: Optional[str] = None,
        dump_paths: Optional[List[str]] = None,
        keylog: Optional[Dict[str, Any]] = None,
        anchor_label: Optional[str] = None,
        related_labels: Optional[List[str]] = None,
        detail: str = "summary",
    ) -> str:
        """Propose field boundaries around corresponding anchors in several captures.

        Supply byte needles, explicit anchor locations, or a key log.
        Explicit locations require ``anchor_length``. A key log can supply
        the anchor and related values for the matching session. With heap
        analysis enabled, parsed chunk bounds can contribute evidence.

        The summary includes proposed fields and evidence counts. Use
        ``detail="full"`` for the field evidence and alternatives. With a
        case directory, save proposals in the analysis record.
        """
        return json.dumps(tools_semantic.propose_layout_result(
            _session, needles=needles, anchors=anchors, occurrence=occurrence,
            delta_start=delta_start, length=length, anchor_length=anchor_length,
            related=related, pointer_quorum=pointer_quorum, heap=heap,
            mixed_ok=mixed_ok, case_dir=case_dir, dump_paths=dump_paths,
            keylog=keylog, anchor_label=anchor_label,
            related_labels=related_labels, detail=detail).payload)

    @mcp.tool()
    def artifact_model_build(
        name: str,
        out_path: str,
        needles: Optional[Dict[str, str]] = None,
        anchors: Optional[List[Dict[str, Any]]] = None,
        meanings: Optional[List[Dict[str, Any]]] = None,
        relationships: Optional[List[Dict[str, Any]]] = None,
        applicability: Optional[Dict[str, Any]] = None,
        occurrence: int = 0,
        delta_start: int = -2048,
        length: int = 6144,
        anchor_length: Optional[int] = None,
        related: Optional[Dict[str, Dict[str, str]]] = None,
        pointer_quorum: Optional[int] = None,
        heap: bool = True,
        prefilter_length: int = 64,
        mixed_ok: bool = False,
        case_dir: Optional[str] = None,
        dump_paths: Optional[List[str]] = None,
        keylog: Optional[Dict[str, Any]] = None,
        anchor_label: Optional[str] = None,
        related_labels: Optional[List[str]] = None,
        detail: str = "summary",
    ) -> str:
        """Build and save an artifact model from a proposed layout.

        Supply the same anchor inputs as ``propose_layout``. Meanings and
        relationships refer to proposed fields. Key-log input can supply
        defaults for both. Write the model to a new JSON file. Use
        ``detail="full"`` to include the model and proposal in the result.
        """
        return json.dumps(tools_semantic.artifact_model_build_result(
            _session, needles=needles, anchors=anchors, occurrence=occurrence,
            delta_start=delta_start, length=length, anchor_length=anchor_length,
            related=related, pointer_quorum=pointer_quorum, heap=heap,
            mixed_ok=mixed_ok, case_dir=case_dir, name=name,
            meanings=meanings or [], relationships=relationships or [],
            applicability=applicability, prefilter_length=prefilter_length,
            out_path=out_path, dump_paths=dump_paths, keylog=keylog,
            anchor_label=anchor_label, related_labels=related_labels,
            detail=detail).payload)

    @mcp.tool()
    def artifact_model_export(
        model_path: str,
        out_path: str,
        plugin_name: Optional[str] = None,
    ) -> str:
        """Validate an artifact model and export it as a Volatility 3 plugin.

        The output must be a new Python file. The result includes its path,
        digest, locator kind, class name, and size.
        """
        return json.dumps(tools_semantic.artifact_model_export_result(
            _session, model_path=model_path, out_path=out_path,
            plugin_name=plugin_name).payload)

    @mcp.tool()
    def artifact_model_validate(
        model_path: str,
        held_out: List[Dict[str, Any]],
        labels: Optional[List[str]] = None,
        plugin_path: Optional[str] = None,
        out_path: Optional[str] = None,
        min_run: int = 64,
        keylog: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Validate a model's plugin on held-out captures.

        Use an expected value list or key-log path per capture. For a
        capture without either, a shared key log can supply expected
        values if its session secrets occur in that capture. A capture
        with no expected values is indeterminate. Captures used to learn
        the model are refused.

        The result gives per-capture findings, totals, and a verdict.
        Use ``out_path`` to write a new model JSON file with the validation
        record. The tool requires Volatility 3.
        """
        return json.dumps(tools_semantic.artifact_model_validate_result(
            _session, model_path=model_path, held_out=held_out, labels=labels,
            plugin_path=plugin_path, out_path=out_path, min_run=min_run,
            keylog=keylog).payload)
