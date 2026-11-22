"""MCP tools: ISF workbench (pakunoda probes, drafts, try-loop).

Moved verbatim out of ``create_server`` (H12 move-only split); ``register``
defines them in the order ``create_server`` always used.
"""

from typing import Any, Dict, List, Optional

from memdiver.app import tools_code_evidence, tools_isf

from ._context import ToolContext


def register(mcp, ctx: ToolContext) -> None:
    """Register the MCP tools for: ISF workbench (pakunoda probes, drafts, try-loop)."""
    # -- ISF workbench: pakunoda probes, versioned ISF drafts in a case, the try-loop.
    @mcp.tool()
    def isf_probe(image_path: str, probe: str, arch: str = "auto",
                  params: Optional[Dict[str, Any]] = None, case_dir: Optional[str] = None,
                  draft: Optional[str] = None) -> str:
        """Run one pakunoda probe on a full image: ``viability``, ``banner``, ``vmcoreinfo``,
        ``kallsyms``, ``btf``, ``init_task``, ``page_table_root``, ``utsname``, ``ksymtab`` or
        ``layout_legs``.

        Rows carry ``Location`` dicts; ``counts``, ``truncated`` and ``timings`` qualify them.
        ``params``: ``limit``, ``va_bits``, ``page_size``, ``type_hints_isf``. ``case_dir`` +
        ``draft`` feed kallsyms/vmcoreinfo/btf/layout_legs findings into that draft. Runs
        inline: kallsyms on a multi-GB image can take over a minute.
        """
        return tools_isf.isf_probe_result(
            image_path, probe, arch=arch, params=params, case_dir=case_dir, draft=draft)

    @mcp.tool()
    def code_evidence(image_path: str, function: str, arch: Optional[str] = None,
                      max_bytes: int = 4096, isf: Optional[str] = None,
                      base: Optional[str] = None) -> str:
        """Decode which struct fields a kernel function touches (code evidence).

        Resolves ``function`` (a kallsyms name or ``0x`` VA) in a FULL kernel image, decodes
        its body and returns one ``kernel_va`` ``Location`` per ``current``/deref access.
        ``isf`` joins ``current`` accesses against that ISF's task_struct members;
        ``base`` keeps one symbolic base (e.g. ``current``). Runs inline (~35 s session setup).
        """
        return tools_code_evidence.code_evidence_result(
            image_path=image_path, function=function, arch=arch, max_bytes=max_bytes,
            base=base, params={"isf": isf} if isf else None)

    @mcp.tool()
    def isf_draft_create(case_dir: str, capture_id: str, name: str, arch: str,
                         banner: Optional[str] = None,
                         base_metadata: Optional[Dict[str, Any]] = None) -> str:
        """Create an empty ISF draft ``name`` for a capture (the image sha256) in a case."""
        return tools_isf.isf_draft_create_result(
            case_dir, capture_id, name, arch, author="agent", banner=banner,
            base_metadata=base_metadata)

    @mcp.tool()
    def isf_draft_list(case_dir: str, capture_id: str) -> str:
        """List the ISF drafts of a capture."""
        return tools_isf.isf_draft_list_result(case_dir, capture_id)

    @mcp.tool()
    def isf_draft_get(case_dir: str, capture_id: str, name: str,
                      only: Optional[Dict[str, List[str]]] = None,
                      version: Optional[str] = None, include_origins: bool = False,
                      limit: int = tools_isf.DEFAULT_LIMIT, search: Optional[str] = None,
                      offset: int = 0) -> str:
        """Materialized summary of a draft; item rows only for ``only`` (``{section: [names]}``;
        an empty list selects the whole section). ``search`` filters names by case-insensitive
        substring; ``offset``/``limit`` page each section (``total``/``truncated`` reported).
        ``version`` reads an older state; ``include_origins`` adds item and field provenance."""
        return tools_isf.isf_draft_get_result(
            case_dir, capture_id, name, only=only, version=version,
            include_origins=include_origins, limit=limit, search=search,
            offset=offset)

    @mcp.tool()
    def isf_draft_set(case_dir: str, capture_id: str, name: str, op: str,
                      args: Dict[str, Any], source: str = "manual", tier: str = "manual",
                      evidence: Optional[List[str]] = None, witnesses: int = 1) -> str:
        """One draft operation: ``op`` is symbol | struct | field | base_type | enum | remove.

        ``args`` are the op's arguments (e.g. struct: ``{"struct": "task_struct", "size": 9792}``);
        a missing one is INVALID_INPUT naming it. Appends an entry with its provenance.
        """
        return tools_isf.isf_draft_set_result(
            case_dir, capture_id, name, op, args, source=source, tier=tier,
            evidence=evidence or (), author="agent", witnesses=witnesses)

    @mcp.tool()
    def isf_draft_import(case_dir: str, capture_id: str, name: str, isf_path: str,
                         only: Optional[Dict[str, List[str]]] = None,
                         source: str = "isf_import", tier: str = "imported",
                         evidence: Optional[List[str]] = None) -> str:
        """Import (a subset, ``only``) of an ISF JSON file into the draft; records its sha256."""
        return tools_isf.isf_draft_import_result(
            case_dir, capture_id, name, isf_path, only=only, source=source, tier=tier,
            evidence=evidence or (), author="agent")

    @mcp.tool()
    def isf_draft_retract(case_dir: str, capture_id: str, name: str, entry_id: str,
                          reason: str = "") -> str:
        """Retract one draft entry by id; the history keeps it and the retraction."""
        return tools_isf.isf_draft_retract_result(
            case_dir, capture_id, name, entry_id, author="agent", reason=reason)

    @mcp.tool()
    def isf_draft_versions(case_dir: str, capture_id: str, name: str,
                           limit: int = tools_isf.DEFAULT_LIMIT) -> str:
        """The version history of a draft."""
        return tools_isf.isf_draft_versions_result(
            case_dir, capture_id, name, limit=limit)

    @mcp.tool()
    def isf_draft_diff(case_dir: str, capture_id: str, name: str,
                       against_version: Optional[str] = None,
                       against_isf: Optional[str] = None,
                       only: Optional[Dict[str, List[str]]] = None,
                       limit: int = tools_isf.DEFAULT_LIMIT) -> str:
        """Diff the draft against an older version OR an ISF file (exactly one); the direction
        is ``against -> draft`` (``added`` = only in the draft)."""
        return tools_isf.isf_draft_diff_result(
            case_dir, capture_id, name, against_version=against_version,
            against_isf=against_isf, only=only, limit=limit)

    @mcp.tool()
    def isf_draft_validate(case_dir: str, capture_id: str, name: str,
                           check_schema: bool = False,
                           limit: int = tools_isf.DEFAULT_LIMIT) -> str:
        """Validate the draft as an ISF document and report per-Volatility-plugin readiness."""
        return tools_isf.isf_draft_validate_result(
            case_dir, capture_id, name, check_schema=check_schema, limit=limit)

    @mcp.tool()
    def isf_draft_export(case_dir: str, capture_id: str, name: str,
                         version: Optional[str] = None, out_path: Optional[str] = None) -> str:
        """Write the draft (at ``version``) as an ISF file; returns path, size and sha256."""
        return tools_isf.isf_draft_export_result(
            case_dir, capture_id, name, version=version, out_path=out_path)

    @mcp.tool()
    def isf_try(image_path: str, case_dir: Optional[str] = None, draft: Optional[str] = None,
                version: Optional[str] = None, isf_path: Optional[str] = None,
                plugin: str = "linux.pslist", ground_truth: Optional[str] = None,
                timeout_s: float = 120.0, min_recall: float = 0.95,
                min_precision: float = 0.95) -> str:
        """Try a draft (``case_dir`` + ``draft`` [+ ``version``]) OR an ISF file on the image with
        a Volatility plugin; returns the verdict, comparison and implicated entries. A draft
        try is appended to the case's analysis record as an ``isf_try`` entry."""
        return tools_isf.isf_try_result(
            image_path, case_dir=case_dir, draft=draft, version=version,
            isf_path=isf_path, plugin=plugin, ground_truth=ground_truth,
            timeout_s=timeout_s, min_recall=min_recall, min_precision=min_precision,
            author="agent")
