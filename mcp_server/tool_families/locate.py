"""Register MCP tools for locating known byte sequences across captures."""

import json
from typing import List, Optional

# Schema enums: a Literal annotation publishes the vocabulary to the agent.
from memdiver.app.vocabulary import PipelineAllocatorName
# Same reason: the key-location tool defaults must be the engine's numbers.
from memdiver.engine.key_location import DEFAULT_MAX_KEY_OFFSETS

from .. import tools_pipeline
from ._context import ToolContext


def register(mcp, ctx: ToolContext) -> None:
    """Register the location tools on the MCP server."""
    @mcp.tool()
    def locate_key(
        dump_paths: List[str],
        key_hex: str = "",
        keylog_line: str = "",
        secret: Optional[dict] = None,
        pcap_field: Optional[dict] = None,
        view: Optional[str] = None,
        max_offsets: int = DEFAULT_MAX_KEY_OFFSETS,
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None,
        allocator: PipelineAllocatorName = "auto",
    ) -> str:
        """Search one or more dumps for known bytes.

        Supply one input: ``key_hex``, ``keylog_line``, a ``secret`` object, or
        a ``pcap_field`` object. A packet field can require a session selector
        when more than one session matches.

        Use ``verdict`` to interpret the result. ``found`` means at least one
        searched dump contains the bytes. ``absent`` applies to the searched
        dumps. ``not_searched`` means no dump was searched. Each unsearched
        row has a null ``present`` value. The hit count can exceed the number
        of reported offsets.

        Supply key material for encrypted Memory Slice dumps. The
        ``allocator`` setting (@ALLOCATOR_CHOICES@) adds heap context where
        available. A match in a freed chunk can be a residual copy.
        """
        return json.dumps(tools_pipeline.locate_key(
            dump_paths=dump_paths,
            key_hex=key_hex,
            keylog_line=keylog_line,
            secret=secret,
            pcap_field=pcap_field,
            view=view,
            max_offsets=max_offsets,
            key_file=key_file,
            passphrase=passphrase,
            kem_key_file=kem_key_file,
            allocator=allocator,
        ))

    @mcp.tool()
    def locate_field_across_pairs(
        pairs: Optional[List[dict]] = None,
        dump_paths: Optional[List[str]] = None,
        field_id: str = "client_random",
        view: Optional[str] = None,
        max_offsets: int = DEFAULT_MAX_KEY_OFFSETS,
        pcap_max_records: Optional[int] = None,
        pcap_max_challenges: Optional[int] = None,
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None,
    ) -> str:
        """Search matched dump and packet capture pairs for a handshake field.

        Supply explicit ``pairs`` or use ``dump_paths`` to discover each run's
        packet capture. The needle comes from that pair's capture.
        A pair can select a session by client random.

        Check each row's status before using the counts. A searched row
        includes a location result. An unpaired row has no packet capture.
        A field-unresolved row has a capture but no usable field value.
        Both remain in the result, and neither supports a claim of absence.
        """
        return json.dumps(tools_pipeline.locate_field_across_pairs(
            pairs=pairs,
            dump_paths=dump_paths,
            field_id=field_id,
            view=view,
            max_offsets=max_offsets,
            pcap_max_records=pcap_max_records,
            pcap_max_challenges=pcap_max_challenges,
            key_file=key_file,
            passphrase=passphrase,
            kem_key_file=kem_key_file,
        ))
