"""MCP tools: key / field location.

Moved verbatim out of ``create_server`` (H12 move-only split); ``register``
defines them in the order ``create_server`` always used. Every default is
imported from its producer, never re-literalled, so this surface cannot
drift from the library.
"""

import json
from typing import List, Optional

# Schema enums: a Literal annotation publishes the vocabulary to the agent.
from memdiver.app.vocabulary import PipelineAllocatorName
# Same reason: the key-location tool defaults must be the engine's numbers.
from memdiver.engine.key_location import DEFAULT_MAX_KEY_OFFSETS

from .. import tools_pipeline
from ._context import ToolContext


def register(mcp, ctx: ToolContext) -> None:
    """Register the MCP tools for: key / field location."""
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
        """Locate a secret you ALREADY HOLD across N dumps — honest three-valued.

        Use this when you have the key bytes (from a key log, a confirmed
        brute-force hit, a paste) and want to know which dumps still contain
        them and where. It is NOT a search for unknown keys — that is
        ``analyze_candidates`` (no oracle) or ``brute_force`` (with one).

        Supply the secret in exactly ONE of four forms; two forms is an error,
        with no precedence, because two forms naming different bytes would
        otherwise return a confident census of the wrong secret:

        * ``key_hex`` — bare hex ("aa bb cc" or "0xaabbcc").
        * ``keylog_line`` — "<LABEL> <client_random_hex> <secret_hex>". This form
          also reports ``secret_type`` and ``client_random``.
        * ``secret`` — {"secret_type", "client_random", "secret"}.
        * ``pcap_field`` — {"pcap_path", "field_id", "client_random"?}: NAME a
          handshake field instead of pasting its bytes, e.g.
          {"pcap_path": "/x/session.pcap", "field_id": "client_random"}. Prefer
          this over transcribing hex out of an ``inspect_pcap`` result — it
          cannot lose a nibble, and it re-resolves against a re-captured
          session. List the ids with ``inspect_pcap(include_fields=True)`` and
          pick one whose ``searchable`` is true; a non-searchable field is
          refused because it matches everywhere. ``client_random`` is required
          only when the capture holds several sessions (guessing is refused).
          The result reports the resolved ``field_id`` in ``secret_type`` and
          the session in ``client_random``.

        ONE dump is enough (unlike every other N-dump tool here).

        READ ``verdict`` FIRST and do not skip to the counts:

        * ``"found"`` — present in at least one searched dump.
        * ``"absent"`` — searched, and provably not there. A real finding.
        * ``"not_searched"`` — NOTHING was read (unreadable/too-small dumps).
          This claims nothing at all and must never be reported as an absence.

        Each per-dump row carries the same discipline: ``present`` is ``null``,
        not ``false``, on any dump whose ``status`` is not ``"searched"``.
        ``hit_count`` is the TRUE occurrence total even when ``offsets`` was
        truncated to ``max_offsets``.

        Partial survival (present in some dumps, absent from others) is the
        NORMAL shape of a real key across a process lifecycle, not a failure —
        on the reference 8-dump OpenSSL run the master secret survives in 2.
        Nothing is persisted. Supply key_file / passphrase / kem_key_file for
        encrypted ``.msl`` inputs.

        ``allocator`` (@ALLOCATOR_CHOICES@) adds non-destructive heap context:
        each dump row with hits gains ``heap``, a list parallel to ``offsets``
        of ``{allocator, chunk_va, chunk_size, state, offset_in_chunk, role}``
        (``null`` outside every chunk) — a hit in a FREED chunk is a residual
        copy. "off" disables it.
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
        """Search N dumps for a handshake field, each from ITS OWN capture.

        ``locate_key`` searches N dumps for ONE needle — right for a single
        session, wrong for a corpus: 40 runs of the same client each negotiated
        their own handshake, so one client random answers about 39 runs it was
        never in. This tool asks the scalable question instead: *for each dump,
        is the ``field_id`` of the capture belonging to THAT dump present in it,
        and where?* The needle varies per pair.

        NO KEY LOG IS READ — the needle comes off the wire — so this works on a
        corpus that ships captures but no ground truth.

        Supply the pairing in exactly ONE of two forms (both is an error, with
        no precedence, because a disagreement would yield a confident census
        read from the wrong capture):

        * ``pairs`` — explicit: [{"dump_path": ..., "pcap_path": ...,
          "client_random": <optional>}, ...]. ``client_random`` picks a session
          when a capture holds several.
        * ``dump_paths`` — discovery: each dump finds the capture of the run it
          lives in (``meta.capture``, then ``run_data/traffic.pcap*``, then a
          capture sitting beside the dumps).

        ``field_id`` defaults to ``client_random`` (32 bytes, unique per
        handshake, present in every TLS version). Browse the alternatives with
        ``inspect_pcap(include_fields=True)`` and pick one whose ``searchable``
        is true; a non-searchable field is refused because it matches
        everywhere.

        READ ``verdict`` FIRST: ``"found"`` / ``"absent"`` (a measured absence)
        / ``"not_searched"`` (NOTHING was read — claims neither).

        Each row in ``pairs`` carries a three-valued ``status`` you must read
        before its numbers:

        * ``"searched"`` — ``location`` holds a ``locate_key``-shaped census
          over that one dump.
        * ``"unpaired"`` — no capture belongs to this dump, so nothing was
          searched. ``location`` is null and ``needle_hex`` is "". This is a ROW,
          not an omission: it keeps the denominator honest.
        * ``"field_unresolved"`` — a capture was found but yields no usable
          ``field_id``; ``detail`` says why. Also not an absence.

        ``counts.captures_distinct`` / ``counts.needles_distinct`` tell you
        whether this was a real pairing or one needle wearing N hats, and
        ``offsets_agree`` / ``common_offset`` whether the field lands at the same
        offset across the dumps that hold it.

        Nothing is persisted. Supply key_file / passphrase / kem_key_file for
        encrypted ``.msl`` inputs.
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
