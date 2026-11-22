"""MCP tools: keyfinders + YARA check/scan + YARA rule library.

Moved verbatim out of ``create_server`` (H12 move-only split); ``register``
defines them in the order ``create_server`` always used. Every default is
imported from its producer, never re-literalled, so this surface cannot
drift from the library.
"""

from typing import Any, Dict, List, Optional

from memdiver.app import tools_keyfinders, tools_yara, tools_yara_rules
# Schema enums: a Literal annotation publishes the vocabulary to the agent.
from memdiver.app.vocabulary import HeapPolicyName

from ._limits import MCP_KEYFINDER_LIMIT, MCP_YARA_LIMIT
from ._context import ToolContext


def register(mcp, ctx: ToolContext) -> None:
    """Register the MCP tools for: keyfinders + YARA check/scan + YARA rule library."""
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
        """Scan the CAPTURED bytes of a dump (.msl, .mdview, raw) for key material.

        ``finders`` default ``["aes_schedule"]`` (``keyfinders_list`` names them).
        ``view``/``offset``/``length`` pick the window in the view's coordinates
        (``va`` default for .msl/.mdview, ``vas`` for .msl, ``raw`` for a flat file).
        A structure straddling a capture gap is never found in invented zeros.
        ``heap_policy``: ``off`` | ``annotate`` (chunk context) | ``mask`` (keep only
        hits inside one chunk's user data) | ``user_data`` (like ``mask`` but freed
        slots kept and flagged ``heap.freed``; @USER_DATA_ALLOCATORS@ only). Every row has ``addr`` + ``space`` +
        ``location``; ``coverage`` says what was scanned and ``truncated`` whether
        ``limit`` cut the rows. ``candidates`` feeds verify/brute_force. With
        ``case_dir`` the hits become the ``key_hits`` case table (joinable to
        ``heap_chunks``/``msl_regions`` by ``case_query``) and ``key_hit`` annotations.
        Runs inline and blocks on a large capture.
        """
        return tools_keyfinders.keyfinders_scan_result(
            dump_path, tuple(finders or tools_keyfinders.DEFAULT_FINDERS), view,
            offset, length, heap_policy, params, case_dir, limit, candidates_out,
            annotate)

    @mcp.tool()
    def yara_check(rule_source: Optional[str] = None, rule_name: Optional[str] = None,
                   case_dir: Optional[str] = None) -> str:
        """Compile a YARA rule WITHOUT scanning: ``valid`` plus ``rule_names``.

        Give ``rule_source`` or a stored ``rule_name`` (+ ``case_dir``), not both.

        A rule that does not compile is an answer, not an error: ``valid: false`` and
        ``errors: [{line, message}]`` (1-based line). ``warnings`` flags a wildcard hex
        string wider than the installed libyara will verify (it matches nothing).
        """
        return tools_yara.yara_check_result(rule_source, rule_name, case_dir)

    @mcp.tool()
    def yara_scan_dump(
        dump_path: str, rule_source: Optional[str] = None, view: Optional[str] = None,
        offset: Optional[int] = None, length: Optional[int] = None,
        limit: int = MCP_YARA_LIMIT, timeout_s: int = tools_yara.DEFAULT_TIMEOUT_S,
        rule_name: Optional[str] = None, case_dir: Optional[str] = None,
    ) -> str:
        """Scan the CAPTURED bytes of ONE dump (.msl, .mdview, raw) with a YARA rule.

        ``view``/``offset``/``length`` pick the window in the view's coordinates (``va``
        default for .msl/.mdview, ``vas`` for .msl, ``raw`` for a flat file). Only captured
        runs are read: a pattern straddling a capture gap is never found in invented
        zeros. Rows carry rule, string_id, ``addr`` + ``space`` + ``location``, length,
        ``matched_hex`` preview, ``va``, ``vas_offset``, ``region``; ``coverage`` says what
        was scanned and ``truncated`` / ``complete`` / ``incomplete_reason`` whether the
        rows are the whole truth. A non-compiling rule is INVALID_INPUT (use ``yara_check``
        for the line). For a many-dump census use ``scan_yara_rule``. Give ``rule_source`` or
        a stored ``rule_name`` (+ ``case_dir``), not both.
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
        """One stored YARA rule with its source.

        ``scope``: ``library`` | ``case`` (exactly that scope) | ``auto`` (default: the case,
        when ``case_dir`` is given, wins over the library).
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
        """Remove a stored YARA rule from exactly ``scope`` (not found if only in the other one).

        An omitted ``scope`` is ``case`` when ``case_dir`` is given, else ``library``. The last
        source is archived to history.
        """
        return tools_yara_rules.yara_rule_delete_result(name, scope, case_dir)
