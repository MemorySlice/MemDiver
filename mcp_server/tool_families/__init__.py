"""MCP tool families: one module per family, each exposing ``register(mcp, ctx)``.

``create_server`` calls :func:`register_tool_families`, which registers the
families in :data:`FAMILIES` order: the exact tool order the single
``create_server`` closure block always had (tool order is part of the
``list_tools`` surface).
"""

from . import (
    annotations,
    artifact_model,
    case,
    code_strings,
    consensus,
    dataset,
    detectors,
    dump_import,
    dump_inspect,
    dump_inspect_raw,
    experiment,
    export,
    format_oracles,
    heap,
    image,
    isf,
    keyfinders_yara,
    locate,
    pcap,
    pipeline_stages,
    structure,
    vol3,
    vol3_dev,
)
from ._context import ToolContext

#: Registration order. Never reorder: ``list_tools`` returns tools in this order.
FAMILIES = (
    dataset,
    dump_inspect,
    heap,
    annotations,
    case,
    keyfinders_yara,
    isf,
    code_strings,
    image,
    vol3,
    format_oracles,
    vol3_dev,
    structure,
    dump_import,
    pipeline_stages,
    dump_inspect_raw,
    consensus,
    artifact_model,
    export,
    locate,
    detectors,
    pcap,
    experiment,
)


def register_tool_families(mcp, ctx: ToolContext) -> None:
    """Register every tool family on *mcp*, in :data:`FAMILIES` order."""
    for family in FAMILIES:
        family.register(mcp, ctx)
