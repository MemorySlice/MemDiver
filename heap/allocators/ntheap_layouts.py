"""NT heap (``_HEAP``) structure offsets and layout profiles, 64-bit user mode.

Sources (see the WINHEAP spec): the ntdll.pdb of Windows 11 25H2 ARM64 build
26200 (volatility3 ISF) and the Vergilius x64 kernel types of 1507 / 1903 /
22H2 / 25H2. Everything a backend walk needs (``_HEAP`` up to ``+0x160``,
``_HEAP_ENTRY``, ``_HEAP_SEGMENT``, ``_HEAP_UCR_DESCRIPTOR``,
``_HEAP_VIRTUAL_ALLOC_ENTRY``, ``_HEAP_FREE_ENTRY``) is identical on every one
of those builds and on ARM64 and x64. Only the front-end fields move:

* ``nt_1903plus`` -- FrontEndHeap ``+0x198``, FrontEndHeapType ``+0x1a2``
  (Win10 1903 .. Win11 25H2, ISF + Vergilius);
* ``nt_1507`` -- FrontEndHeap ``+0x170``, FrontEndHeapType ``+0x17a``
  (Win10 1507, Vergilius). 1511 .. 1809 are not covered by any source.

A profile is never chosen from a version string: :mod:`.ntheap_backend` tries
both and keeps the one whose ``_LFH_HEAP.Heap`` points back at the heap
(:func:`frontend_profile`). The LFH structures (``_LFH_HEAP`` and below) come
from the 26200 ntdll.pdb ISF; the subsegment / UserBlocks offsets, the
``FirstAllocationOffset`` rule and the per-block header encoding were verified on
the Win10 22H2 (19045) x64 ssh.exe minidumps (4 processes, one active LFH each).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Tuple

from memdiver.heap.allocators.winheap_common import WinReader as Reader


# -- signatures and flags ------------------------------------------------------------

SEGMENT_SIGNATURE = 0xFFEEFFEE   # _HEAP(_SEGMENT).SegmentSignature
HEAP_SIGNATURE = 0xEEFFEEFF      # _HEAP.Signature
USERDATA_SIGNATURE = 0xF0E0D0C0  # _HEAP_USERDATA_HEADER.Signature (LFH)
ENCODE_FLAG = 0x100000           # _HEAP.EncodeFlagMask: entries are XOR-encoded
FRONTEND_LFH = 2                 # _HEAP.FrontEndHeapType
#: Heaps reserved by RtlCreateHeap start on the 64 KiB allocation granularity.
HEAP_ALIGNMENT = 0x10000

GRANULARITY = 16                 # _HEAP_ENTRY size and block granularity
ENTRY_SIZE = 0x10

ENTRY_BUSY = 0x01
ENTRY_EXTRA_PRESENT = 0x02
ENTRY_FILL_PATTERN = 0x04
ENTRY_VIRTUAL_ALLOC = 0x08
ENTRY_LAST = 0x10

# -- _HEAP / _HEAP_SEGMENT (identical 1507 .. 25H2 up to 0x160) ----------------------

H_SEGMENT_SIGNATURE = 0x010
H_SEGMENT_LIST_ENTRY = 0x018     # _HEAP_SEGMENT.SegmentListEntry (list node)
H_HEAP = 0x028
H_BASE_ADDRESS = 0x030
H_FIRST_ENTRY = 0x040
H_LAST_VALID_ENTRY = 0x048
H_UCR_SEGMENT_LIST = 0x060
H_FLAGS = 0x070
H_FORCE_FLAGS = 0x074
H_ENCODE_FLAG_MASK = 0x07C
H_ENCODING = 0x080               # a whole _HEAP_ENTRY; bytes [8, 16) are the XOR mask
H_VIRTUAL_MEMORY_THRESHOLD = 0x094
H_SIGNATURE = 0x098
H_PROCESS_HEAPS_LIST_INDEX = 0x0D0
H_VIRTUAL_ALLOCD_BLOCKS = 0x110
H_SEGMENT_LIST = 0x120
H_FREE_LISTS = 0x150

# -- smaller structures ---------------------------------------------------------------

UCR_SEGMENT_ENTRY = 0x10         # _HEAP_UCR_DESCRIPTOR.SegmentEntry (list node)
UCR_ADDRESS = 0x20
UCR_SIZE = 0x28

FREE_ENTRY_LIST = 0x10           # _HEAP_FREE_ENTRY.FreeList (list node)

VALLOC_COMMIT_SIZE = 0x20        # _HEAP_VIRTUAL_ALLOC_ENTRY
VALLOC_RESERVE_SIZE = 0x28
VALLOC_BUSY_BLOCK = 0x30
VALLOC_HEADER = 0x40             # user data follows the entry

LFH_SUBSEGMENT_ZONES = 0x008     # _LFH_HEAP (0xcf0 on 26200)
LFH_HEAP = 0x018
ZONE_NEXT_INDEX = 0x010          # _LFH_BLOCK_ZONE (0x18)
#: The ``_HEAP_SUBSEGMENT`` array follows the zone header. Its exact start is
#: not pinned by any source (0x18 = right after the header, 0x20 = 16-aligned
#: for the SLIST_HEADER inside each subsegment); the walk keeps the one whose
#: subsegments' UserBlocks point back at them.
ZONE_ARRAY_STARTS = (0x20, 0x18)
SUBSEGMENT_SIZE = 0x40
SUB_USER_BLOCKS = 0x08           # _HEAP_SUBSEGMENT
SUB_BLOCK_SIZE = 0x24            # u16, 16-byte units including the 0x10 header
SUB_BLOCK_COUNT = 0x28           # u16
SUB_SIZE_INDEX = 0x2A
UD_SUBSEGMENT = 0x00             # _HEAP_USERDATA_HEADER (0x38)
UD_SIZE_INDEX = 0x10
UD_GUARD_PAGE = 0x11
UD_SIGNATURE = 0x14
UD_ENCODED_OFFSETS = 0x18        # StrideAndOffset: lo16 FirstAllocationOffset, hi16 BlockStride
UD_BITMAP_SIZE = 0x20            # _RTL_BITMAP_EX.SizeOfBitMap (u64)
UD_BITMAP_BUFFER = 0x28          # _RTL_BITMAP_EX.Buffer
UD_BITMAP_DATA = 0x30
UD_HEADER = 0x38
#: ``FirstAllocationOffset`` = align16(``UD_BITMAP_DATA`` + bitmap bytes + this):
#: 0x40 / 0x50 / 0x60 for 8 / 16 / 32 bitmap bytes on every subsegment of the
#: Win10 19045 x64 dumps (178 subsegments, 4 processes).
FAO_BITMAP_PAD = 0x08

# -- LFH block header: bytes [8, 16) of the _HEAP_ENTRY at each block start ----------
# Validated on Win10 22H2 19045 x64 (11,719 blocks of 4 ssh.exe processes; 0 misses).
# The first 8 bytes of the entry are the previous block's PreviousBlockPrivateData.
LFH_HDR_CODE = 0x08              # u32 SubSegmentCode, encoded (see ``lfh_header_code``)
LFH_HDR_SEGMENT_OFFSET = 0x0E    # u8, 0 on every validated block
LFH_HDR_UNUSED = 0x0F            # u8 UnusedBytes: 0x80 = free; 0x80 | n = busy, n unused
LFH_UNUSED_FLAG = 0x80
LFH_UNUSED_MASK = 0x7F


def lfh_header_code(key: int, heap: int, entry: int, user_blocks: int) -> int:
    """The encoded ``SubSegmentCode`` word ntdll writes into an LFH block header.

    ``RtlpLFHKey ^ (u32)_HEAP ^ (u32)(entry >> 4) ^ (((entry - UserBlocks) >> 4) << 16)``:
    the decoded value is the block's offset inside UserBlocks (16-byte units) in
    the high half and zero in the low half, so a correct key, heap and block
    position reproduce the stored word exactly. Derived from the 19045 x64 dumps.
    """
    units = ((entry - user_blocks) >> 4) & 0xFFFF
    return (key ^ heap ^ (entry >> 4) ^ (units << 16)) & 0xFFFF_FFFF


@dataclass(frozen=True)
class FrontEndOffsets:
    """Where one build family keeps ``FrontEndHeap`` / ``FrontEndHeapType``."""

    name: str
    front_end_heap: int
    front_end_heap_type: int


NT_1903_PLUS = FrontEndOffsets("nt_1903plus", 0x198, 0x1A2)
NT_1507 = FrontEndOffsets("nt_1507", 0x170, 0x17A)
FRONTEND_PROFILES: Tuple[FrontEndOffsets, ...] = (NT_1903_PLUS, NT_1507)


@dataclass(frozen=True)
class FrontEnd:
    """The resolved front end of one heap.

    ``profile`` is ``None`` when no profile's self-check holds; ``lfh_va`` is
    set only for a validated LFH front end; ``refusal`` names why an LFH that a
    profile claims was not accepted.
    """

    profile: Optional[FrontEndOffsets]
    kind: int
    lfh_va: Optional[int] = None
    refusal: Optional[str] = None


def _profile_claim(reader: Reader, heap: int,
                   profile: FrontEndOffsets) -> Tuple[Optional[int], Optional[int]]:
    """``(FrontEndHeapType, FrontEndHeap)`` as *profile* reads them."""
    return (reader.u8(heap + profile.front_end_heap_type),
            reader.u64(heap + profile.front_end_heap))


def _lfh_points_back(reader: Reader, heap: int, lfh: Optional[int]) -> bool:
    return bool(lfh) and reader.u64((lfh or 0) + LFH_HEAP) == heap


def frontend_profile(reader: Reader, heap: int) -> FrontEnd:
    """Pick the front-end profile by self-check, never by build number.

    A profile is *confirmed* when its FrontEndHeapType is 2 (LFH) and the
    ``_LFH_HEAP`` it points at names this heap in ``+0x18``. Accept one
    confirmed LFH profile. Report a refusal when both profiles qualify
    or when the current LFH claim fails validation. Otherwise,
    report the first supported layout that reads a type of 0 or 1.
    The backend walk does not require an LFH profile.
    """
    claims = {p.name: _profile_claim(reader, heap, p) for p in FRONTEND_PROFILES}
    confirmed = [p for p in FRONTEND_PROFILES
                 if claims[p.name][0] == FRONTEND_LFH
                 and _lfh_points_back(reader, heap, claims[p.name][1])]
    if len(confirmed) == 1:
        return FrontEnd(confirmed[0], FRONTEND_LFH, lfh_va=claims[confirmed[0].name][1])
    if len(confirmed) > 1:
        return FrontEnd(None, FRONTEND_LFH, refusal="front-end profile ambiguous: "
                        "both nt_1903plus and nt_1507 point at a valid _LFH_HEAP")
    current = claims[NT_1903_PLUS.name][0]
    if current == FRONTEND_LFH:
        return FrontEnd(NT_1903_PLUS, FRONTEND_LFH, refusal="_LFH_HEAP.Heap != heap "
                        "(FrontEndHeapType 2 but the front end does not point back)")
    for profile in FRONTEND_PROFILES:
        kind = claims[profile.name][0]
        if kind in (0, 1):
            return FrontEnd(profile, kind)
    return FrontEnd(None, current or 0, refusal="no front-end profile self-check holds")

