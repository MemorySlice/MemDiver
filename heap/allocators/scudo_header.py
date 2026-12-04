"""Scudo block header codec without third-party imports, shared by the learner and plugins.

Scudo (Android's hardened allocator) puts one packed 64-bit header at the start of every
primary block. The user pointer is ``block + HEADER_SIZE``. The bit layout is AOSP
``chunk.h`` ``UnpackedHeader``:

====================  ======  =====================================================
Field                 Bits    Meaning
====================  ======  =====================================================
ClassId               0..7    size class of the region (0 is the batch class)
State                 8..9    0 available, 1 allocated, 2 quarantined
OriginOrWasZeroed     10..11  0 malloc, 1 new, 2 new[], 3 memalign
SizeOrUnusedBytes     12..31  requested size of a primary block
Offset                32..47  distance (in 16-byte units) from block to header
Checksum              48..63  CRC of header, address and a per-process cookie
====================  ======  =====================================================

The checksum needs the process cookie, so nobody outside the process can verify it. The
first 48 bits (class, state, origin, size, offset) are therefore the literal part of a
header: :func:`header_needle` returns them as 6 bytes, and a scan for those bytes at
16-byte alignment finds every block of one signature without a size-class table.

The block between the two marker lines is inlined verbatim into synthesized Volatility 3
plugins (:func:`runtime_source`), so it must stay standard-library only and Python 3.8
compatible, with no imports of its own.
"""

from __future__ import annotations

# memdiver-scudo-runtime: begin
#: Bytes before the user pointer (the packed header is the first 8 of them).
SCUDO_HEADER_SIZE = 16
#: Bytes of a header that do not depend on the per-process cookie (bits 0..47).
SCUDO_NEEDLE_LENGTH = 6
#: ``State`` values.
SCUDO_STATE_AVAILABLE = 0
SCUDO_STATE_ALLOCATED = 1
SCUDO_STATE_QUARANTINED = 2
#: The exact ``/proc/<pid>/maps`` label of a primary region (never a prefix match:
#: ``[anon:scudo:primary_reserve]`` holds no blocks).
SCUDO_PRIMARY_MAPPING = "[anon:scudo:primary]"
#: The label prefix of every Scudo mapping (primary, secondary).
SCUDO_MAPPING_PREFIX = "[anon:scudo:"


def scudo_pack_header(class_id, size, origin=0, state=1, offset=0, checksum=0):
    """The 8 little-endian header bytes for the given fields."""
    word = ((int(class_id) & 0xFF) | ((int(state) & 3) << 8) | ((int(origin) & 3) << 10)
            | ((int(size) & 0xFFFFF) << 12) | ((int(offset) & 0xFFFF) << 32)
            | ((int(checksum) & 0xFFFF) << 48))
    return word.to_bytes(8, "little")


def scudo_unpack_header(data):
    """``{class_id, state, origin, size, offset, checksum}`` of the first 8 bytes of *data*."""
    word = int.from_bytes(bytes(data[:8]), "little")
    return {"class_id": word & 0xFF, "state": (word >> 8) & 3, "origin": (word >> 10) & 3,
            "size": (word >> 12) & 0xFFFFF, "offset": (word >> 32) & 0xFFFF,
            "checksum": (word >> 48) & 0xFFFF}


def scudo_header_needle(class_id, origin, size, state=1, offset=0):
    """The 6 cookie-free header bytes of one block signature (the scan needle)."""
    return scudo_pack_header(class_id, size, origin, state, offset)[:SCUDO_NEEDLE_LENGTH]


def scudo_parse_signature(signature):
    """``(class_id, origin, size)`` of ``scudo:c<class>:o<origin>:s<size>``.

    A ``#...`` suffix (content-paired row keys) is dropped first. Raises ValueError when
    a field is missing or not a number.
    """
    base = str(signature).split("#", 1)[0]
    parts = base.split(":")
    if not parts or parts[0] != "scudo":
        raise ValueError("not a Scudo signature: %r" % (signature,))
    fields = {}
    for part in parts[1:]:
        if part[:1] in ("c", "o", "s") and part[1:].isdigit():
            fields[part[:1]] = int(part[1:])
    if set(fields) != {"c", "o", "s"}:
        raise ValueError("Scudo signature %r needs c<class>, o<origin> and s<size>"
                         % (signature,))
    return fields["c"], fields["o"], fields["s"]


def scudo_signature(class_id, origin, size):
    """The canonical signature string of one block kind."""
    return "scudo:c%d:o%d:s%d" % (int(class_id), int(origin), int(size))


def scudo_block_starts(data, base, needle):
    """Block addresses in ``data`` (read from address *base*) whose header starts with *needle*.

    Only 16-byte-aligned addresses count: a primary block starts on its region's grid,
    and every Scudo block size is a multiple of 16.
    """
    found = []
    position = data.find(needle)
    while position != -1:
        if (base + position) % SCUDO_HEADER_SIZE == 0:
            found.append(base + position)
        position = data.find(needle, position + 1)
    return found


def scudo_mask_literals(mask):
    """``[(index, value)]`` of the static bytes of a mask token string (``[]`` without one)."""
    if not mask:
        return []
    return [(index, int(token, 16)) for index, token in enumerate(str(mask).split())
            if token != "??"]


def scudo_mask_score(literals, data):
    """Fraction of the mask's static bytes that *data* matches; ``None`` without a mask."""
    if not literals:
        return None
    matched = sum(1 for index, value in literals if index < len(data) and data[index] == value)
    return round(matched / float(len(literals)), 4)


class ScudoSite(object):
    """One learned block kind of a ``scudo_block`` locator, ready to scan."""

    def __init__(self, site):
        self.signature = str(site["signature"])
        self.size = int(site["size"])
        self.keys = list(site.get("keys") or ())
        self.needle = scudo_header_needle(site["class_id"], site["origin"], site["size"],
                                          site.get("state", SCUDO_STATE_ALLOCATED))
        self.literals = scudo_mask_literals(site.get("mask"))
        self.blocks = 0

    def score(self, data):
        """The mask agreement of one block's user bytes (a rank, never a filter)."""
        return scudo_mask_score(self.literals, data)


def proof_mapping_names(recipe):
    """Mapping names where a ``scudo_block`` recipe learned the derived state of its keys."""
    names = set()
    for locator in recipe.get("locators") or ():
        if locator.get("kind") == "scudo_block":
            for site in (locator.get("params") or {}).get("sites") or ():
                names.update(site.get("proof_mappings") or ())
    return names


def scudo_block_mapping_names(recipe):
    """Mapping names the ``scudo_block`` locators of *recipe* scan for blocks."""
    names = set()
    for locator in recipe.get("locators") or ():
        if locator.get("kind") == "scudo_block":
            params = locator.get("params") or {}
            names.update(params.get("mapping_names") or (SCUDO_PRIMARY_MAPPING,))
    return names


def scudo_split_runs(runs, intervals):
    """``(inside, outside)``: ``(start, length)`` *runs* split at *intervals*.

    Each list keeps the address order of the runs."""
    if not intervals:
        return [], list(runs)
    ordered = sorted(intervals)
    inside, outside = [], []
    for start, length in runs:
        end, cursor = start + length, start
        for low, high in ordered:
            if high <= cursor or low >= end:
                continue
            low = max(low, cursor)
            if low > cursor:
                outside.append((cursor, low - cursor))
            high = min(high, end)
            inside.append((low, high - low))
            cursor = high
        if cursor < end:
            outside.append((cursor, end - cursor))
    return inside, outside


def scudo_tiered_runs(runs, tiers):
    """*runs* split at each tier of intervals in turn: tier 1 parts first, the rest last."""
    ordered, rest = [], list(runs)
    for intervals in tiers:
        inside, rest = scudo_split_runs(rest, intervals)
        ordered.extend(inside)
    return ordered + rest


def scudo_read_tiers(mappings, proof_names, block_names):
    """The intervals of *mappings* in the order a size-capped proof read takes them.

    *mappings* is ``[(start, end, name, file_backed)]``. Tier 1 is the learned proof
    mappings. Tier 2 is the Scudo heap: the mappings the locator scans and every other
    ``[anon:scudo:`` mapping. Tier 3 is the other anonymous memory. File-backed memory
    (apk, odex, libraries) is not in a tier, so :func:`scudo_tiered_runs` reads it last.
    In a large app it can fill ``FIND_MAX_BYTES`` before the heap is read."""
    tiers = ([], [], [])
    for start, end, name, file_backed in mappings:
        if name in proof_names:
            tiers[0].append((start, end))
        elif name in block_names or name.startswith(SCUDO_MAPPING_PREFIX):
            tiers[1].append((start, end))
        elif not file_backed:
            tiers[2].append((start, end))
    return list(tiers)
# memdiver-scudo-runtime: end


#: The markers around the block inlined into synthesized plugins.
RUNTIME_BEGIN = "# memdiver-scudo-runtime: begin\n"
RUNTIME_END = "# memdiver-scudo-runtime: end\n"


def runtime_source() -> str:
    """The inlined block: this file's text between the two runtime markers, verbatim."""
    from memdiver.engine.thread_frames import marked_block

    return marked_block(__file__, RUNTIME_BEGIN, RUNTIME_END)
