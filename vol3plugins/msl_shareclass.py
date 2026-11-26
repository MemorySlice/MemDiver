"""Encode and decode the MemDiver MSL block for physical-frame share classes.

A producer-defined Structural block belongs in an extension segment
(MSL spec v1.1.0, sections 4.3 and 4.6). Append the extension after the
End-of-Capture block and close it with an End-of-Extension block and its
SegmentHash. This block records classifications derived from the image's
page-frame evidence for a set of member processes. Consumers can use
BlockLength to skip a type they do not recognize.

Type number :data:`BLOCK_TYPE` (``0x1F5C``) is in the Structural range and is not defined by
the specification (it defines 0x1001 VAS Map and 0x1003 Pointer Graph, and its prose names
seek tables as a future Structural view, so the low numbers are left free). The payload
starts with the producer tag :data:`TAG`, so a future registration of the same number by
the specification is detected instead of misread.

Payload (little-endian)::

    +0x00  var  Tag            b"memdiver.shareclass/1" NUL, padded to 8 bytes
    +0     4    SubjectPid     the process this capture holds
    +4     1    PageSizeLog2   12
    +5     1    ClassCount     entries of the class table
    +6     1    FlagCount      entries of the flag table
    +7     1    Reserved       0
    +8     4    MemberCount    pids of the member set the classes are relative to
    +12    4    RegionCount
    class table   ClassCount x (u8 code, u8 len incl. NUL, name), padded to 8
    flag table    FlagCount  x (u8 bit,  u8 len incl. NUL, name), padded to 8
    members       MemberCount x u32 pid, padded to 8
    regions       RegionCount x:
        16  RegionUUID   the Memory Region block (its first block), as Key Hint does (sec. 8)
        8   BaseAddr     the region's base VA (address-keyed joins, sec. 8)
        4   RunCount
        4   Reserved
        RunCount x 16:  u32 PageCount, u8 Class, u8 Flags, u16 Reserved, u64 FirstPfn

A run is pages of one class and flag set whose PFNs are consecutive (``FirstPfn + i``);
:data:`NO_PFN` marks pages without a frame (swapped, not resident). Class code 0 is
``unclassified`` (no classified page covers it). The tables travel in the payload, so a
reader decodes the codes the producer used, not its own constants.

Share classes are relative to the MEMBER SET (a page shared by two members is private when
only one of them is classified): ``member_pids`` says which set.

Import rule of this directory: standard library and the sibling ``msl_slim`` only here (no
``volatility3`` either); Python 3.8 syntax.
"""
import heapq
import logging
import struct
import uuid
from typing import Any, Dict, Iterable, Iterator, List, NamedTuple, Optional, Sequence, Tuple

from . import msl_slim

vollog = logging.getLogger(__name__)

BLOCK_TYPE = 0x1F5C
TAG = b"memdiver.shareclass/1"
NO_PFN = (1 << 64) - 1
UNCLASSIFIED = "unclassified"

#: Codes written by this producer: 0 = unclassified, then ``frames.SHARE_CLASSES`` in order.
CLASS_CODES = (UNCLASSIFIED, "private_dirty", "private_clean", "private_file_cow",
               "shared_lineage", "shared_file", "shmem", "zero", "swapped", "not_resident")
#: Flag bits written by this producer (``ClassifiedPage`` fields of ``frames.py``).
FLAG_BITS = ("smear_conflict", "possibly_shared")

_HEAD = struct.Struct("<IBBBBII")
_REGION = struct.Struct("<16sQII")
_RUN = struct.Struct("<IBBHQ")


class ShareClassFormatError(ValueError):
    """The payload is not a ``memdiver.shareclass/1`` block or is truncated."""


class ShareRun(NamedTuple):
    """Store pages with the same class and flags.

    Frame numbers are consecutive from ``first_pfn``. If it is ``None``,
    the run has no recorded frame numbers.
    """

    page_count: int
    share_class: str
    first_pfn: Optional[int]
    flags: Tuple[str, ...] = ()


class RegionShareClasses(NamedTuple):
    """Identify one region and store its page classifications as runs."""

    region_uuid: uuid.UUID
    base_addr: int
    runs: Tuple[ShareRun, ...]

    @property
    def page_count(self) -> int:
        return sum(run.page_count for run in self.runs)


class ShareClassMap(NamedTuple):
    """Store classifications for one process relative to the listed members."""

    subject_pid: int
    member_pids: Tuple[int, ...]
    regions: Tuple[RegionShareClasses, ...]
    page_size_log2: int = 12

    @property
    def page_size(self) -> int:
        return 1 << self.page_size_log2


class PageClass(NamedTuple):
    """The classification of one expanded page in a share-class map."""

    va: int
    share_class: str
    pfn: Optional[int]
    flags: Tuple[str, ...]


# --- building runs from classified pages -------------------------------------------------

def runs_from_pages(base_addr: int, page_count: int, pages: Iterable[object],
                    page_size: int = 4096) -> Tuple[ShareRun, ...]:
    """Run-length runs covering ``page_count`` pages from ``base_addr``.

    ``pages`` are ``frames.ClassifiedPage``-like records (``va``, ``length``, ``pfn``,
    ``share_class``, ``smear_conflict``, ``possibly_shared``); a record longer than a page
    (a merged not-resident block) covers each of its pages. Pages no record covers are
    :data:`UNCLASSIFIED`. Where records overlap, the later one wins.

    Sparse: the cost follows the records, not ``page_count``, so a Go / glibc reservation of
    many GiB with a few resident pages does not allocate a slot per page. The result equals
    the per-page reference :func:`_fill_slots` + :func:`_merge_slots`.
    """
    records = _clipped_records(base_addr, page_count, pages, page_size)
    return _merge_pieces(_covering_pieces(records), page_count)


#: ``(lo, hi, first, share_class, pfn, flags)``: a record's slots ``[lo, hi)`` in the region.
_Record = Tuple[int, int, int, str, Optional[int], Tuple[str, ...]]
#: ``(start, stop, share_class, pfn at start, flags)``: slots one record wins.
_Piece = Tuple[int, int, str, Optional[int], Tuple[str, ...]]


def _clipped_records(base_addr: int, page_count: int, pages: Iterable[object],
                     page_size: int) -> List[_Record]:
    """Each record's slot range clipped to ``[0, page_count)``, in input order."""
    records = []  # type: List[_Record]
    for page in pages:
        first = (int(page.va) - base_addr) // page_size  # type: ignore[attr-defined]
        count = max(int(page.length) // page_size, 1)  # type: ignore[attr-defined]
        lo, hi = max(first, 0), min(first + count, page_count)
        if lo < hi:
            flags = tuple(name for name in FLAG_BITS if getattr(page, name, False))
            records.append((lo, hi, first, str(page.share_class),  # type: ignore[attr-defined]
                            getattr(page, "pfn", None), flags))
    return records


def _covering_pieces(records: Sequence[_Record]) -> List[_Piece]:
    """The slots each record wins (the LAST record covering a slot), in slot order."""
    bounds = sorted({bound for record in records for bound in record[:2]})
    order = sorted(range(len(records)), key=lambda index: records[index][0])
    active = []  # type: List[Tuple[int, int]]  # (-input index, hi): latest record on top
    pieces, k = [], 0  # type: List[_Piece], int
    for lo, hi in zip(bounds, bounds[1:]):
        while k < len(order) and records[order[k]][0] <= lo:
            heapq.heappush(active, (-order[k], records[order[k]][1]))
            k += 1
        while active and active[0][1] <= lo:
            heapq.heappop(active)
        if active:
            _lo, _hi, first, share_class, pfn, flags = records[-active[0][0]]
            pieces.append((lo, hi, share_class, None if pfn is None else int(pfn) + lo - first,
                           flags))
    return pieces


def _merge_pieces(pieces: Sequence[_Piece], page_count: int) -> Tuple[ShareRun, ...]:
    """Runs over ``[0, page_count)``: the pieces, gaps as one :data:`UNCLASSIFIED` run each."""
    runs = []  # type: List[ShareRun]
    cursor = 0
    for start, stop, share_class, pfn, flags in pieces:
        if start > cursor:
            _extend_runs(runs, start - cursor, UNCLASSIFIED, None, ())
        _extend_runs(runs, stop - start, share_class, pfn, flags)
        cursor = stop
    if cursor < page_count:
        _extend_runs(runs, page_count - cursor, UNCLASSIFIED, None, ())
    return tuple(runs)


def _extend_runs(runs: List[ShareRun], count: int, share_class: str, pfn: Optional[int],
                 flags: Tuple[str, ...]) -> None:
    if runs and _continues(runs[-1], share_class, pfn, flags):
        runs[-1] = runs[-1]._replace(page_count=runs[-1].page_count + count)
    else:
        runs.append(ShareRun(count, share_class, pfn, flags))


def _fill_slots(slots: list, base_addr: int, page: Any, page_size: int) -> None:
    """Per-page reference of :func:`runs_from_pages` (one slot per page): pins the sparse path."""
    first = (int(page.va) - base_addr) // page_size
    count = max(int(page.length) // page_size, 1)
    flags = tuple(name for name in FLAG_BITS if getattr(page, name, False))
    pfn = getattr(page, "pfn", None)
    for i in range(max(first, 0), min(first + count, len(slots))):
        page_pfn = None if pfn is None else int(pfn) + (i - first)
        slots[i] = (str(page.share_class), page_pfn, flags)


def _merge_slots(slots: Sequence[Optional[tuple]]) -> Tuple[ShareRun, ...]:
    """Per-page reference of :func:`runs_from_pages`: runs of the filled slots."""
    runs = []  # type: List[ShareRun]
    for slot in slots:
        share_class, pfn, flags = slot if slot is not None else (UNCLASSIFIED, None, ())
        if runs and _continues(runs[-1], share_class, pfn, flags):
            runs[-1] = runs[-1]._replace(page_count=runs[-1].page_count + 1)
        else:
            runs.append(ShareRun(1, share_class, pfn, flags))
    return tuple(runs)


def _continues(run: ShareRun, share_class: str, pfn: Optional[int],
               flags: Tuple[str, ...]) -> bool:
    if run.share_class != share_class or run.flags != flags:
        return False
    if run.first_pfn is None or pfn is None:
        return run.first_pfn is None and pfn is None
    return pfn == run.first_pfn + run.page_count


def expand_pages(share_map: ShareClassMap) -> Iterator[PageClass]:
    """Every page of every region, in region then page order."""
    size = share_map.page_size
    for region in share_map.regions:
        va = region.base_addr
        for run in region.runs:
            for i in range(run.page_count):
                pfn = None if run.first_pfn is None else run.first_pfn + i
                yield PageClass(va, run.share_class, pfn, run.flags)
                va += size


def class_spans(share_map: ShareClassMap) -> List[Tuple[int, int, str]]:
    """``(va, length, share_class)`` of every run (the ``private_frames.ClassSpan`` shape)."""
    spans = []
    for region in share_map.regions:
        va = region.base_addr
        for run in region.runs:
            length = run.page_count * share_map.page_size
            spans.append((va, length, run.share_class))
            va += length
    return spans


# --- encoding ----------------------------------------------------------------------------

def _pad8(data: bytes) -> bytes:
    return data + b"\x00" * (-len(data) % 8)


def _label_table(names: Sequence[str], codes: Sequence[int]) -> bytes:
    out = b""
    for code, name in zip(codes, names):
        raw = name.encode("ascii") + b"\x00"
        out += struct.pack("<BB", code, len(raw)) + raw
    return _pad8(out)


def encode_payload(share_map: ShareClassMap) -> bytes:
    """The block payload of ``share_map`` (raises ``ValueError`` on an unknown class/flag)."""
    class_code = {name: code for code, name in enumerate(CLASS_CODES)}
    head = _pad8(TAG + b"\x00") + _HEAD.pack(
        share_map.subject_pid, share_map.page_size_log2, len(CLASS_CODES), len(FLAG_BITS), 0,
        len(share_map.member_pids), len(share_map.regions))
    tables = (_label_table(CLASS_CODES, range(len(CLASS_CODES)))
              + _label_table(FLAG_BITS, range(len(FLAG_BITS))))
    members = _pad8(b"".join(struct.pack("<I", pid) for pid in share_map.member_pids))
    body = b"".join(_encode_region(region, class_code) for region in share_map.regions)
    return head + tables + members + body


def _encode_region(region: RegionShareClasses, class_code: Dict[str, int]) -> bytes:
    out = _REGION.pack(region.region_uuid.bytes, region.base_addr, len(region.runs), 0)
    for run in region.runs:
        if run.share_class not in class_code:
            raise ValueError("unknown share class %r" % (run.share_class,))
        out += _RUN.pack(run.page_count, class_code[run.share_class], _flag_bits(run.flags), 0,
                         NO_PFN if run.first_pfn is None else run.first_pfn)
    return out


def _flag_bits(flags: Iterable[str]) -> int:
    bits = 0
    for name in flags:
        if name not in FLAG_BITS:
            raise ValueError("unknown share-class flag %r" % (name,))
        bits |= 1 << FLAG_BITS.index(name)
    return bits


# --- decoding ----------------------------------------------------------------------------

def is_share_class_payload(payload: bytes) -> bool:
    """Whether ``payload`` carries this producer's tag (a clash on the type number is not)."""
    return bytes(payload[:len(TAG) + 1]) == TAG + b"\x00"


def decode_payload(payload: bytes) -> ShareClassMap:
    """Decode a block with the MemDiver share-class tag.

    Raise :class:`ShareClassFormatError` for an incorrect tag, truncated
    data or label text that cannot be decoded as ASCII.
    """
    data = bytes(payload)
    if not is_share_class_payload(data):
        raise ShareClassFormatError("payload does not start with the %r tag" % TAG.decode())
    try:
        return _decode(data)
    except (struct.error, IndexError, UnicodeDecodeError) as exc:
        raise ShareClassFormatError("truncated share-class payload: %s" % exc)


def _decode(data: bytes) -> ShareClassMap:
    offset = len(_pad8(TAG + b"\x00"))
    subject, log2, n_classes, n_flags, _r, n_members, n_regions = _HEAD.unpack_from(data, offset)
    offset += _HEAD.size
    classes, offset = _read_labels(data, offset, n_classes)
    flags, offset = _read_labels(data, offset, n_flags)
    members = struct.unpack_from("<%dI" % n_members, data, offset)
    offset += len(_pad8(b"\x00" * 4 * n_members))
    regions = []
    for _ in range(n_regions):
        region, offset = _read_region(data, offset, classes, flags)
        regions.append(region)
    return ShareClassMap(subject, tuple(members), tuple(regions), log2)


def _read_labels(data: bytes, offset: int, count: int) -> Tuple[Dict[int, str], int]:
    start, labels = offset, {}
    for _ in range(count):
        code, length = struct.unpack_from("<BB", data, offset)
        raw = data[offset + 2:offset + 2 + length]
        if len(raw) != length or not length:
            raise IndexError("label table runs past the payload")
        labels[code] = raw[:-1].decode("ascii")
        offset += 2 + length
    return labels, start + len(_pad8(b"\x00" * (offset - start)))


def _read_region(data: bytes, offset: int, classes: Dict[int, str],
                 flags: Dict[int, str]) -> Tuple[RegionShareClasses, int]:
    raw_uuid, base, n_runs, _r = _REGION.unpack_from(data, offset)
    offset += _REGION.size
    runs = []
    for _ in range(n_runs):
        count, code, bits, _r2, pfn = _RUN.unpack_from(data, offset)
        offset += _RUN.size
        names = tuple(flags.get(bit, "flag%d" % bit) for bit in range(8) if bits >> bit & 1)
        runs.append(ShareRun(count, classes.get(code, "class%d" % code),
                             None if pfn == NO_PFN else pfn, names))
    return RegionShareClasses(uuid.UUID(bytes=raw_uuid), base, tuple(runs)), offset


def decode_blocks(blocks: Iterable[Tuple[int, bytes]]) -> Optional[ShareClassMap]:
    """Return the last valid share-class block in file order, or None.

    Skip payloads from other producers. Log a malformed share-class block
    and keep the previous valid result.
    """
    found = None
    for block_type, payload in blocks:
        if int(block_type) != BLOCK_TYPE or not is_share_class_payload(payload):
            continue
        try:
            found = decode_payload(payload)
        except ShareClassFormatError as exc:
            vollog.warning("skipping a malformed share-class block: %s", exc)
    return found


# --- reading the block off a reader ------------------------------------------------------

def share_class_map_of(reader: Any, blake3_module: Any = None) -> Optional[ShareClassMap]:
    """The block of a MemDiver ``MslReader`` or an ``msl_slim.MslSlimReader``, else None.

    Only VERIFIED extension segments count (spec 4.6). MemDiver's reader verifies them
    itself; for the slim reader the segments after the End-of-Capture block are checked
    here (chain continuity, SegmentHash, BlockCount) with ``hashlib`` or ``blake3_module``.
    A BLAKE3 container without ``blake3_module`` cannot be verified: None (logged).
    """
    share_classes = getattr(reader, "share_classes", None)
    if callable(share_classes):
        return share_classes()
    return decode_blocks(_slim_verified_blocks(reader, blake3_module))


def _slim_verified_blocks(reader: Any, blake3_module: Any) -> List[Tuple[int, bytes]]:
    blocks = getattr(reader, "blocks", None) or []
    if not blocks or blocks[-1].block_type != msl_slim.END_OF_CAPTURE:
        return []
    try:
        hasher, factory = msl_slim.chain_hashers(reader.file_header.hash_algo, blake3_module)
    except msl_slim.MslSlimUnsupported as exc:
        vollog.warning("share-class block not read (segment unverifiable): %s", exc)
        return []
    eoc = blocks[-1]
    report = msl_slim.VerifyReport(hash_algo=reader.file_header.hash_algo)
    msl_slim._check_segments(reader, report, eoc,
                             hasher(reader.read_bytes(eoc.file_offset, eoc.block_length)),
                             hasher, factory)
    found = []  # type: List[Tuple[int, bytes]]
    for check in report.segments:
        if not check.verified:
            break  # verification is prefix-closed
        framed = msl_slim._frame_segment(reader, check.index, check.start)
        for hdr in (framed[1] if framed else ()):
            if hdr.block_type == BLOCK_TYPE and not hdr.compressed:
                found.append((hdr.block_type,
                              bytes(reader.read_bytes(hdr.payload_offset, hdr.payload_length))))
    return found
