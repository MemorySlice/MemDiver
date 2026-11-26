"""Expose the versioned capture analysis record through MCP."""

from typing import List, Optional

from memdiver.app import tools_annotations

from ._context import ToolContext


def register(mcp, ctx: ToolContext) -> None:
    """Register tools to read and update capture annotations."""
    # -- annotations.* : the versioned analysis record of a capture ----------
    # ``case_dir`` is required until the Case abstraction (default
    # ~/.memdiver/cases/<name>) lands. Locations are dicts as in
    # ``Location.to_dict()``: {"space": "physical", "value": 4096, ...}.
    @mcp.tool()
    def annotations_list(
        case_dir: str, capture_id: str, kind: Optional[str] = None,
        include_superseded: bool = False,
    ) -> str:
        """List what has been concluded about a capture (its analysis record).

        Returns the CURRENT entries of ``capture_id`` in ``case_dir`` (an
        entry replaced by a newer one, and retractions, are hidden unless
        ``include_superseded``). Each entry has id, kind, author
        (human/agent/tool:<name>), locations, length, label, payload, support
        and a ``superseded`` flag. ``case_dir`` is required.
        """
        return tools_annotations.annotations_list_result(
            case_dir, capture_id, kind, include_superseded)

    @mcp.tool()
    def annotations_add(
        case_dir: str, capture_id: str, kind: str = "annotation",
        author: str = "agent", locations: Optional[List[dict]] = None,
        label: str = "", payload: Optional[dict] = None,
        support: Optional[List[dict]] = None, length: Optional[int] = None,
    ) -> str:
        """Record a conclusion about a capture (append-only, never edits history).

        ``locations`` are dicts like ``{"space": "physical", "value": 4096}``
        (spaces: physical, kernel_va, process_va [needs pid], msl_va, msl_vas,
        module_rel [needs module], object_field [needs object_id],
        file_offset). ``support`` is a list of ``{"kind", "ref"}`` evidence
        items. ``author`` is human, agent or tool:<name>. Returns the stored
        entry including its id.
        """
        return tools_annotations.annotations_add_result(
            case_dir, capture_id, kind, author, locations, label, payload,
            support, length)

    @mcp.tool()
    def annotations_supersede(
        case_dir: str, capture_id: str, entry_id: str, author: str = "agent",
        kind: Optional[str] = None, locations: Optional[List[dict]] = None,
        label: Optional[str] = None, payload: Optional[dict] = None,
        support: Optional[List[dict]] = None, length: Optional[int] = None,
    ) -> str:
        """Correct an entry: append a replacement that supersedes ``entry_id``.

        Fields you omit are inherited from the old entry; the old one stays in
        the log, flagged superseded. Use ``annotations_list`` for entry ids.
        """
        changes = {"kind": kind, "locations": locations, "label": label,
                   "payload": payload, "support": support, "length": length}
        return tools_annotations.annotations_supersede_result(
            case_dir, capture_id, entry_id, author,
            **{k: v for k, v in changes.items() if v is not None})

    @mcp.tool()
    def annotations_retract(
        case_dir: str, capture_id: str, entry_id: str, author: str = "agent",
        reason: str = "",
    ) -> str:
        """Append a retraction for a stored analysis entry."""
        return tools_annotations.annotations_retract_result(
            case_dir, capture_id, entry_id, author, reason)
