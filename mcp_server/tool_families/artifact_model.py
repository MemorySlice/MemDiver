"""MCP tools: pointer xrefs, layout proposals, artifact models.

Moved verbatim out of ``create_server`` (H12 move-only split); ``register``
defines them in the order ``create_server`` always used.
"""

import json
from typing import Any, Dict, List, Optional

from memdiver.app import tools_semantic

from .. import tools_xref
from ._context import ToolContext


def register(mcp, ctx: ToolContext) -> None:
    """Register the MCP tools for: pointer xrefs, layout proposals, artifact models."""
    _session = ctx.session

    @mcp.tool()
    def xref_pointers(
        dump_path: str, target_va: int, span_before: int = 0,
        span_after: int = 1, word_size: int = 8, alignment: int = 8,
        max_refs: int = 1000, exclude_target: bool = False,
    ) -> str:
        """Who points here: captured words holding a pointer into a target.

        Target interval is ``[target_va - span_before, target_va + span_after)``
        in a VA-bearing dump (.msl / core; a raw dump is an ``xref.no_va_view``
        error). Each ref carries ``holder_va``, ``value``, ``target_delta`` (the
        field offset it points at) and ``holder_region``. ``coverage`` states
        ``uncaptured_gap_bytes`` -- memory never captured is NOT scanned, not
        "no pointers"; ``truncated`` means ``max_refs`` cut the list short.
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
        """Propose field boundaries around a verified anchor, learned from N dumps.

        ``detail`` is ``"summary"`` (default) or ``"full"``. The summary keeps
        ``instances``, ``unanchored``, ``warnings``, ``class_counts``,
        ``base_delta``/``total_size``, ``bounds_evidence``, keylog outputs and
        per-field ``name``/``kind``/``delta``/``length`` (+ ``alternatives_count``);
        it OMITS ``structure``, the top-level ``alternatives`` and each field's
        ``evidence``/``alternatives`` and lists them in ``omitted``. Pass
        ``detail="full"`` to get everything.

        Key-log mode (instead of typing per-dump hex): pass ``dump_paths`` and
        ``keylog`` = ``{"path": shared NSS key log}`` | ``{"text": content}`` |
        ``{"per_dump": {dump_path: keylog_path}}``. Each dump is anchored on the
        session whose ``anchor_label`` secret occurs in it (default
        ``CLIENT_TRAFFIC_SECRET_0``, else the TLS 1.2 ``CLIENT_RANDOM`` master
        secret); ``related_labels`` defaults to the session's other labels.
        The result adds ``keylog_resolution`` and ``suggested_meanings``.

        Anchors resolve exactly as in ``anchor_consensus`` (exactly one of
        ``needles`` ``{dump_path: hex}`` or ``anchors``). ``anchor_length``
        defaults to the needle length (required with anchors). ``related`` is
        ``{name: {dump_path: hex}}``: other verified values (e.g. client_random)
        expected at one constant delta; ``heap`` proposes object bounds from the
        allocator chunk. Returns the ``fields`` (delta, length, kind, evidence,
        alternatives), ``base_delta``/``total_size``, a ``structure`` and
        ``class_counts``. With ``case_dir`` one ``structure_proposal`` record
        entry per capture is appended (ids in ``record_entries``).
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
        """Learn a layout (see ``propose_layout``) and build the artifact model.

        ``detail="summary"`` (default) returns ``path``, ``sha256``, ``problems``
        and a ``model_summary`` and OMITS ``model`` and ``proposal`` (listed in
        ``omitted``; the model is in the file at ``path``). ``detail="full"``
        returns both.

        Keylog-driven with ``meanings`` / ``relationships`` omitted, they
        default from the key log: the anchor and each related secret labelled
        with its NSS label, ``client_random`` unlabelled, each secret
        ``owned_by`` ``client_random`` (only fields actually found).

        ``meanings`` is ``[{field, meaning, label, support: [{kind, ref}]}]``,
        ``relationships`` ``[{kind, source, target}]`` (kind owned_by /
        same_object / pointer); both must name PROPOSED fields, else the call is
        refused (INVALID_INPUT, e.g. "names an unproposed field").
        ``applicability`` is ``{library, library_version, arch, os, states,
        cohorts}``. The model JSON is written to ``out_path`` (a NEW ``.json``
        file, never overwritten); returns the model, ``path`` and ``sha256``.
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
        """Export an artifact model (JSON) as a Volatility3 plugin.

        The model must load and pass ``check()`` (else INVALID_INPUT listing the
        problems). The plugin is written to ``out_path`` (a NEW ``.py`` file,
        never overwritten); returns ``path``, ``sha256``, ``locator_kind``,
        ``class_name`` and ``bytes``. Volatility3 is not needed to export.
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
        """Validate a model's plugin on held-out captures against ground truth.

        ``keylog`` (``{"path"}`` | ``{"text"}``, one shared NSS key log) gives
        the expected values of captures naming neither ``keylog_path`` nor
        ``expected``: only sessions whose client_random occurs in the capture
        count, and a capture with none is ``indeterminate``.

        ``held_out`` is ``[{dump_path, keylog_path}]`` (NSS keylog file) or
        ``[{dump_path, expected: [{label, owner_hex, value_hex}]}]`` -- exactly
        one per capture. A dump the model was learned on is refused
        (``semantic.held_out_leak``). ``labels`` defaults to the model's
        labelled assertions. Returns per-capture results, ``totals``
        (expected/tp/fp/fn/relationships) and a ``verdict``. ``out_path`` (a NEW
        ``.json``) receives the model with its validation recorded. Needs the
        volatility3 extra.
        """
        return json.dumps(tools_semantic.artifact_model_validate_result(
            _session, model_path=model_path, held_out=held_out, labels=labels,
            plugin_path=plugin_path, out_path=out_path, min_run=min_run,
            keylog=keylog).payload)
