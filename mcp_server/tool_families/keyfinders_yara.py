"""Register MCP tools for structural key finders, YARA scans, and rule management."""

from typing import Any, Dict, List, Optional

from memdiver.app import tools_keyfinders, tools_yara, tools_yara_rules
# Schema enums: a Literal annotation publishes the vocabulary to the agent.
from memdiver.app.vocabulary import HeapPolicyName

from ._limits import MCP_KEYFINDER_LIMIT, MCP_YARA_LIMIT
from ._context import ToolContext


def register(mcp, ctx: ToolContext) -> None:
    """Register the key finder and YARA tools on the MCP server."""
    @mcp.tool()
    def keyfinders_list() -> str:
        """List the key finders (structure-based key recognisers) and the ``params`` each reads."""
        return tools_keyfinders.keyfinders_list_result()

    @mcp.tool()
    def keyfinders_scan(
        dump_path: str, finders: Optional[List[str]] = None, view: Optional[str] = None,
        offset: Optional[int] = None, length: Optional[int] = None,
        heap_policy: HeapPolicyName = "annotate", params: Optional[Dict[str, Any]] = None,
        case_dir: Optional[str] = None, limit: int = MCP_KEYFINDER_LIMIT,
        candidates_out: Optional[str] = None, annotate: bool = True,
    ) -> str:
        """Scan captured bytes for structures recognized by the selected finders.

        Use ``view``, ``offset``, and ``length`` to set the window. The default
        finder is ``aes_schedule``. Results include location, coverage,
        truncation, and candidate records.

        ``off`` skips heap context. ``annotate`` adds it. ``mask`` requires
        the first byte to have the user-data role and the last byte to be
        in the same parsed chunk. ``user_data`` also accepts freed payload
        and flags freed chunks. This policy supports @USER_DATA_ALLOCATORS@.

        A case directory stores the hit table and, when ``annotate`` is true,
        the annotation entries.
        """
        return tools_keyfinders.keyfinders_scan_result(
            dump_path, tuple(finders or tools_keyfinders.DEFAULT_FINDERS), view,
            offset, length, heap_policy, params, case_dir, limit, candidates_out,
            annotate)

    @mcp.tool()
    def yara_check(rule_source: Optional[str] = None, rule_name: Optional[str] = None,
                   case_dir: Optional[str] = None) -> str:
        """Compile inline or stored YARA source and report the result.

        Return rule names on success. Report compiler errors with line
        numbers when available. Warnings can identify strings too wide
        for libyara to validate.
        """
        return tools_yara.yara_check_result(rule_source, rule_name, case_dir)

    @mcp.tool()
    def yara_scan_dump(
        dump_path: str, rule_source: Optional[str] = None, view: Optional[str] = None,
        offset: Optional[int] = None, length: Optional[int] = None,
        limit: int = MCP_YARA_LIMIT, timeout_s: int = tools_yara.DEFAULT_TIMEOUT_S,
        rule_name: Optional[str] = None, case_dir: Optional[str] = None,
    ) -> str:
        """Scan the captured bytes of one dump with a YARA rule.

        Use inline source or a stored rule name. Set the search window with
        ``view``, ``offset``, and ``length``. Matches cannot span missing bytes.
        Each row gives the rule, string ID, and location. Use the coverage and
        completion fields to assess the result.
        """
        return tools_yara.yara_scan_dump_result(
            dump_path, rule_source, view, offset, length, limit, timeout_s,
            rule_name, case_dir)

    @mcp.tool()
    def yara_rule_list(case_dir: Optional[str] = None) -> str:
        """List stored YARA rules: the per-user library and, with ``case_dir``, the case's.

        Rows (no source): name, ``scope`` (library | case), sha256, size, version, updated,
        ``compiles``, ``errors``, ``rule_names``, ``modified_externally``; ``shadows`` marks a
        case rule that hides a library one of the same name. An unreadable rule is a row with
        ``error``; a missing ``case_dir`` leaves the library rows and sets ``case_error``.
        """
        return tools_yara_rules.yara_rule_list_result(case_dir)

    @mcp.tool()
    def yara_rule_get(name: str, case_dir: Optional[str] = None,
                      scope: Optional[str] = None) -> str:
        """Return a stored rule with its source.

        Use ``library`` or ``case`` to select one scope. The default checks the
        selected case before the library.
        """
        return tools_yara_rules.yara_rule_get_result(name, case_dir, scope)

    @mcp.tool()
    def yara_rule_put(name: str, rule_source: str, scope: Optional[str] = None,
                      case_dir: Optional[str] = None) -> str:
        """Store a YARA rule as ``name`` in ``scope`` (``library`` or ``case`` + ``case_dir``).

        An omitted ``scope`` is ``case`` when ``case_dir`` is given, else ``library``.

        The rule is compile-checked; a draft that does not compile is SAVED and flagged
        (``stored.compiles: false``, ``check.errors`` with lines). The previous version is kept
        in the scope's history. Scan or check it later by ``rule_name``.
        """
        return tools_yara_rules.yara_rule_put_result(name, rule_source, scope, case_dir)

    @mcp.tool()
    def yara_rule_delete(name: str, scope: Optional[str] = None,
                         case_dir: Optional[str] = None) -> str:
        """Remove a rule from the selected scope and archive its last source.

        If no scope is supplied, use the case when given, or the user
        library otherwise.
        """
        return tools_yara_rules.yara_rule_delete_result(name, scope, case_dir)
