"""Register MCP tools for disassembly, detector fixtures, and captured strings."""

from typing import Any, Dict, List, Optional

from memdiver.app import tools_detector_fixtures, tools_disasm, tools_strings

from ._limits import MCP_STRINGS_LIMIT
from ._context import ToolContext


def register(mcp, ctx: ToolContext) -> None:
    """Register the tools on the MCP server."""
    @mcp.tool()
    def disasm(dump_path: str, address: int, length: int, arch: str = "auto",
               view: Optional[str] = None, mode: Optional[str] = None,
               max_insns: int = tools_disasm.DEFAULT_MAX_INSNS,
               case_dir: Optional[str] = None) -> str:
        """Disassemble ``length`` bytes at ``address`` of a dump; captured stretches only.

        ``address`` is in the view's own space (kernel/process VA for ``.mdview``, MSL VA for
        ``.msl``, file offset for a flat file). ``arch``: auto, x86_64, x86, aarch64, arm,
        mips, mipsel (``mode="thumb"`` for Thumb). Rows: ``addr``, ``location``, ``bytes``,
        ``mnemonic``, ``op_str``; ``stops`` lists undecodable bytes, ``coverage`` the capture
        gaps (never decoded across). With ``case_dir`` the rows become the ``disasm`` table.
        """
        return tools_disasm.disasm_result(
            dump_path, address, length, arch=arch, view=view, mode=mode,
            max_insns=max_insns, case_dir=case_dir)

    @mcp.tool()
    def detector_fixtures_run(
        artifact_kind: str, artifact: str, fixtures: Optional[List[dict]] = None,
        params: Optional[Dict[str, Any]] = None, case_dir: Optional[str] = None,
    ) -> str:
        """Run positive and negative controls for a detector.

          Set ``artifact_kind`` to ``keyfinder`` and supply a finder name, or
          set it to ``yara`` and supply the rule source. A run without fixtures
          returns ``indeterminate``. Inline ``fixtures`` replace the default
          controls. Each fixture has a name, sample, and expected matches
          or a ``no_match`` expectation.

          A default run can include case fixtures and saves its verdicts if
          a case directory is supplied. Inline fixtures and parameter
          overrides leave the saved verdicts intact.
        """
        return tools_detector_fixtures.detector_fixtures_run_result(
            artifact_kind, artifact, fixtures, params, case_dir)

    @mcp.tool()
    def detector_fixtures_add(
        case_dir: str, name: str, artifact_kind: str, artifact: str, sample: Dict[str, Any],
        expect: Dict[str, Any], params: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Store a detector fixture in a case. ``artifact`` is a finder name or a YARA RULE name.

        ``sample``: ``{"hex"}`` | ``{"base64"}`` | ``{"dump_path", "offset", "length"}`` (a wholly
        captured range). ``expect``: ``{"matches": [{"offset": N, ...}]}`` (sample-relative) or
        ``{"no_match": true}`` for a decoy. An overwrite keeps the old version in ``history/``.
        """
        return tools_detector_fixtures.detector_fixtures_add_result(
            case_dir, name, artifact_kind, artifact, sample, expect, params)

    @mcp.tool()
    def detector_fixtures_list(
        case_dir: Optional[str] = None, artifact_kind: Optional[str] = None,
        artifact: Optional[str] = None,
    ) -> str:
        """List bundled and (with ``case_dir``) stored detector fixtures with their ``last_verdict``."""
        return tools_detector_fixtures.detector_fixtures_list_result(
            case_dir, artifact_kind, artifact)

    @mcp.tool()
    def detector_fixtures_remove(case_dir: str, name: str) -> str:
        """Retire a stored detector fixture (its definition is archived under ``history/``)."""
        return tools_detector_fixtures.detector_fixtures_remove_result(case_dir, name)

    @mcp.tool()
    def strings_table(
        dump_path: str, view: Optional[str] = None, offset: Optional[int] = None,
        length: Optional[int] = None, min_len: int = 4,
        encodings: Optional[List[str]] = None, case_dir: Optional[str] = None,
        limit: int = MCP_STRINGS_LIMIT,
    ) -> str:
        """List printable strings in captured bytes.

          Use ``view``, ``offset``, and ``length`` to select the search window.
          The default encodings are ASCII and UTF-16LE. A match cannot span
          a capture gap. Rows include the location, encoding, value, and
          indicators such as URLs or IP addresses.

          Check ``coverage`` for the bytes read and ``truncated`` for a result
          cut at the row limit. With ``case_dir``, save the rows to the
          strings table.
        """
        region = tools_strings._region_of(offset, length)
        return tools_strings.strings_table_result(
            dump_path, view, region, min_len,
            tuple(encodings or tools_strings.DEFAULT_ENCODINGS), limit, case_dir)
