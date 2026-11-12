"""``linux.dmcrypt --nosymbols``: dm-crypt volume keys from the physical layer alone.

Used when the device-mapper structures cannot be walked (no symbol table, no dm_mod
symbols, no ``crypt_config`` offsets).  One pass over the physical layer finds every AES
encryption key schedule (``struct crypto_aes_ctx.key_enc``) and every LUKS magic / LUKS2
JSON start; the schedules are paired the way dm-crypt keeps them (XTS data/tweak, ESSIV
data/IV key) and each pair is offered to the resident LUKS headers.  A LUKS digest match
(O2) is the only way to ``proven``; every other pair is ``unverified:nosymbols``.  O3 is not
attempted: it needs the backing device's page cache, which only the walk reaches.

The plugin (``dmcrypt.DmCrypt``) imports this module lazily: it imports ``dmcrypt`` itself.
"""

import array
import logging
import os
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterator, List, NamedTuple, Optional, Sequence, Tuple, Union

from volatility3.framework import interfaces, renderers
from volatility3.framework.renderers import format_hints

from .dmcrypt import (AES_CTX_SIZE, LUKS_SCAN_NEEDLES, NONE, O3_NA, PROVEN, UNVERIFIED, LuksIndex, Verdict,
                      _schedule_at, build_luks_index, proof_label, prove_o2)
from .kernel_common import SafeReader
from .secrets import aes, aes_scan, luks
from .secrets import offsets as dm_offsets

vollog = logging.getLogger(__name__)

NOSYM_STRIDE = 4  # crypto_aes_ctx.key_enc is a u32 array: its start is 4-byte aligned
NOSYM_OVERLAP = 1024  # bytes read twice per scan chunk: a 484-byte ctx starting in the chunk
NOSYM_MAX_SCHEDULES = 200000  # confirmed schedules kept per scan (each ~200 bytes of RAM)
NOSYM_MAX_O2_TRIES = 64  # key variants (one LUKS PBKDF2 each) tried per resident LUKS UUID
NOSYM_SOURCE = "phys-schedule"
NOSYM_UNVERIFIED = "unverified:nosymbols"
_NO_PAGE_CACHE = ("n/a", "nosymbols: no page cache", "")


# --------------------------------------------------------------------------- the scan


def nosym_xts_layouts() -> List[aes_scan.XtsLayout]:
    """XTS schedule pairs to look for: every two-slot data/tweak driver ctx of
    ``AES_CTX_LAYOUTS`` (x86 AES-NI 496, arm64 CE 488) plus two packed ``crypto_aes_ctx``
    (``adjacent``, 484 bytes apart, half order unknown)."""
    layouts: Dict[Tuple[int, str], aes_scan.XtsLayout] = {}
    for driver, (_alignment, slots) in sorted(dm_offsets.AES_CTX_LAYOUTS.items()):
        roles = dict(slots)
        if set(roles) != {"data", "tweak"}:
            continue
        low_role = min(slots, key=lambda slot: slot[1])[0]
        distance = abs(roles["data"] - roles["tweak"])
        layouts.setdefault((distance, low_role), aes_scan.XtsLayout(distance, low_role, driver))
    layouts.setdefault((AES_CTX_SIZE, "data"), aes_scan.XtsLayout(AES_CTX_SIZE, "data", "adjacent", False))
    return sorted(layouts.values())


def _stdlib_schedule_offsets(image: bytes, stride: int) -> List[int]:
    return sorted({offset for offset, _len in aes_scan.candidate_offsets(image, aes.SBOX, stride=stride)})


def numpy_schedule_finder() -> Optional[Callable[[bytes, int], List[int]]]:
    """MemDiver's vectorised ``find_aes_schedules`` as an offset finder, when importable and
    not disabled by ``MEMDIVER_PUREPY_CRYPTO=1``; else None (the stdlib prefilter is used)."""
    if os.environ.get("MEMDIVER_PUREPY_CRYPTO", "").strip().lower() in ("1", "true", "yes", "on"):
        return None
    try:
        from memdiver.algorithms.keyfinders.aes_schedule import find_aes_schedules as np_find
    except Exception:  # ImportError, or a broken numpy: the stdlib path gives the same hits
        return None

    def offsets(image: bytes, stride: int) -> List[int]:
        matches = np_find(image, key_bits=(128, 192, 256), orientations=("forward",),
                          byte_orders=("natural",), stride=stride, min_confidence=0.99)
        return sorted({match.offset for match in matches})
    return offsets


_WORD_TYPECODE = "I" if array.array("I").itemsize == 4 else "L"


def le_word_image(data: bytes, byteorder: str) -> bytes:
    """The little-endian byte image of ``data``'s u32 words (big-endian kernels store each
    schedule word swapped); a trailing partial word is dropped, as ``_le_words`` does."""
    if byteorder == "little":
        return data
    words = array.array(_WORD_TYPECODE, data[:len(data) - len(data) % 4])
    words.byteswap()
    return words.tobytes()


class NeedleHit(NamedTuple):
    """A LUKS magic / LUKS2 JSON start found by the same pass."""

    address: int
    needle: bytes


def find_needles(data: bytes, needles: Sequence[bytes], limit: int) -> List[Tuple[int, bytes]]:
    """``(offset, needle)`` of every non-overlapping occurrence starting before ``limit``,
    in offset order (what ``MultiStringScanner`` reports for needles that cannot overlap)."""
    found = []
    for needle in needles:
        position = data.find(needle)
        while 0 <= position < limit:
            found.append((position, needle))
            position = data.find(needle, position + len(needle))
    return sorted(found)


class ScheduleScanner(interfaces.layers.ScannerInterface):
    """Yields an ``aes_scan.ScheduleHit`` for every AES encryption schedule in the layer, and a
    ``NeedleHit`` for every occurrence of ``needles`` (one physical pass for both).

    ``finder(image, stride)`` proposes offsets (numpy or the stdlib prefilter); each one is
    confirmed by the full schedule (``_schedule_at``), which also runs O1 on the whole
    ``crypto_aes_ctx``.  Hits in the chunk overlap are left to the next chunk.
    """

    thread_safe = True

    def __init__(self, byteorder: str = "little", stride: int = NOSYM_STRIDE,
                 finder: Optional[Callable[[bytes, int], List[int]]] = None,
                 needles: Sequence[bytes] = ()) -> None:
        super().__init__()
        self.overlap = NOSYM_OVERLAP
        self.byteorder, self.stride = byteorder, stride
        self.finder = finder or _stdlib_schedule_offsets
        self.needles = tuple(needles)
        self.schedules = True  # cleared once the caller has enough schedules

    def __call__(self, data: bytes, data_offset: int) -> Iterator[Union[aes_scan.ScheduleHit, NeedleHit]]:
        data = bytes(data)
        for offset, needle in find_needles(data, self.needles, self.chunk_size):
            yield NeedleHit(data_offset + offset, needle)
        if not self.schedules:
            return
        image = le_word_image(data, self.byteorder)
        for offset in self.finder(image, self.stride):
            if offset >= self.chunk_size:
                continue
            hit = _schedule_at(data, image, offset, self.byteorder)
            if hit is not None:
                yield aes_scan.ScheduleHit(data_offset + offset, hit.key, hit.full_ctx)


@dataclass
class ScanResult:
    """One pass over the physical layer: schedules, LUKS needle hits and what was scanned."""

    schedules: List[aes_scan.ScheduleHit]
    luks_hits: List[Tuple[int, bytes]]
    backend: str
    size: int


def scan_physical(context: Any, physical: Any, byteorder: str = "little", max_bytes: int = 0,
                  progress: Optional[Callable] = None) -> ScanResult:
    """Every AES schedule and LUKS needle of the first ``max_bytes`` (0 = all) of ``physical``."""
    finder = numpy_schedule_finder()
    size = physical.maximum_address - physical.minimum_address + 1
    if max_bytes and max_bytes < size:
        vollog.warning("--nosymbols-max-bytes: scanning %d of %d bytes", max_bytes, size)
        size = max_bytes
    scanner = ScheduleScanner(byteorder, NOSYM_STRIDE, finder, LUKS_SCAN_NEEDLES)
    result = ScanResult([], [], "numpy" if finder is not None else "stdlib", size)
    seen = set()
    for hit in physical.scan(context, scanner, progress_callback=progress,
                             sections=[(physical.minimum_address, size)]):
        if isinstance(hit, NeedleHit):
            result.luks_hits.append((int(hit.address), bytes(hit.needle)))
        elif scanner.schedules and hit.address not in seen:
            seen.add(hit.address)
            result.schedules.append(hit)
            if len(result.schedules) >= NOSYM_MAX_SCHEDULES:
                vollog.warning("--nosymbols: %d schedules found, schedule scan stopped at %#x",
                               len(result.schedules), hit.address)
                scanner.schedules = False
    return result


# --------------------------------------------------------------------------- O2 binding


@dataclass
class LuksTarget:
    """A resident LUKS header the nosymbols mode binds a candidate key to."""

    uuid_hex: str
    address: int
    header: Any
    cipher: str = ""
    kind: str = ""  # xts | essiv | single ('' = not an AES cipher: no candidate fits)
    key_bytes: int = 0
    sector_size: Optional[int] = None
    ivmode: str = ""


def luks_target(uuid_hex: str, address: int, header: Any) -> LuksTarget:
    """The cipher, key size and candidate kind a LUKS header asks for."""
    target = LuksTarget(uuid_hex, address, header)
    try:
        segment = luks.segment_crypto(header)[0]
        spec = luks.parse_cipher_spec(segment["cipher"] or "", segment["key_bytes"])
    except (IndexError, luks.LuksParseError, ValueError, TypeError):
        return target
    target.cipher, target.key_bytes = segment["cipher"] or "", segment["key_bytes"] or 0
    target.sector_size = segment["sector_size"]
    target.ivmode = (spec.ivmode or "") + (":" + spec.ivopts if spec.ivopts else "")
    if spec.cipher == "aes":
        target.kind = "xts" if spec.chainmode == "xts" else "essiv" if spec.ivmode == "essiv" else "single"
    return target


def luks_targets(index: LuksIndex) -> List[LuksTarget]:
    """One target per resident LUKS UUID (its first parsed header copy)."""
    return [luks_target(uuid_hex, *index.for_uuid(uuid_hex)[0]) for uuid_hex in sorted(index.headers)]


def _pool(target: LuksTarget, paired: Sequence[aes_scan.Candidate],
          singles: Sequence[aes_scan.Candidate]) -> List[aes_scan.Candidate]:
    """Candidates that fit ``target``: its pair kind and key length (ESSIV falls back to the
    unpaired schedules); kernel ctx (full O1) first, then known half order."""
    fits = [c for c in paired if c.kind == target.kind and len(c.key) == target.key_bytes]
    if target.kind in ("essiv", "single"):
        fits += [c for c in singles if len(c.key) == target.key_bytes]
    return sorted(fits, key=lambda c: (not c.o1_full, not c.order_known))


@dataclass
class Binding:
    """The outcome for one LUKS target: the candidate (and key variant) its digest accepted."""

    target: LuksTarget
    candidate: Optional[aes_scan.Candidate] = None
    key: Optional[bytes] = None
    o2: Tuple[str, str, Optional[int]] = ("n/a", "", None)
    tries: int = 0
    untried: int = 0


def bind_luks(index: LuksIndex, target: LuksTarget, paired: Sequence[aes_scan.Candidate],
              singles: Sequence[aes_scan.Candidate], max_tries: int = NOSYM_MAX_O2_TRIES) -> Binding:
    """O2 for every fitting candidate (both XTS half orders when unknown), up to ``max_tries``
    PBKDF2 runs; the first digest match binds that key to the header's UUID."""
    binding = Binding(target)
    if not target.kind:
        binding.o2 = ("n/a", "cipher %s: no AES schedule can hold its key" % (target.cipher or "?"), None)
        return binding
    dm_uuid = "CRYPT-LUKS%d-%s-" % (getattr(target.header, "version", 2), target.uuid_hex)
    variants = [(c, key) for c in _pool(target, paired, singles) for key in aes_scan.key_variants(c)]
    binding.untried = max(0, len(variants) - max_tries)
    last: Tuple[str, str, Optional[int]] = ("n/a", "no %d-byte %s candidate in memory" % (
        target.key_bytes, target.kind), None)
    for candidate, key in variants[:max_tries]:
        binding.tries += 1
        result = prove_o2(index, dm_uuid, key)
        if result[0] == "pass":
            binding.candidate, binding.key, binding.o2 = candidate, key, result
            return binding
        last = result if result[0] == "fail" or last[0] != "fail" else last
    if last[0] == "fail":
        last = ("fail", "%d candidate key(s) tried, no digest matched: %s" % (binding.tries, last[1]), last[2])
    binding.o2 = last
    return binding


# --------------------------------------------------------------------------- rows


@dataclass
class NosymRow:
    """One output row: a resident LUKS header (proven / none) or an unbound candidate pair."""

    name: str
    uuid: str
    address: int
    verdict: Verdict
    detail: str
    cipher: Optional[str] = None
    iv: Optional[str] = None
    sector_size: Optional[int] = None
    key_size: Optional[int] = None
    driver: Optional[str] = None


def _candidate_detail(candidate: aes_scan.Candidate) -> str:
    where = ", ".join("%#x" % a for a in candidate.addresses)
    detail = "%s pair %s (schedules @%s)" % (candidate.kind, candidate.layout, where)
    if candidate.kind == "single":
        detail = "single schedule @%s" % where
    if candidate.copies > 1:
        detail += ", %d copies" % candidate.copies
    if not candidate.order_known:
        detail += ", xts half order unknown"
    return detail


def _o1_of(candidate: aes_scan.Candidate) -> str:
    return "O1:schedule" if candidate.o1_full else "O1:key_enc"


def binding_row(binding: Binding) -> NosymRow:
    """The row of one resident LUKS header: proven key, or none (and why)."""
    target, candidate = binding.target, binding.candidate
    row = NosymRow("luks%d-%s" % (getattr(target.header, "version", 2), target.uuid_hex[:8]),
                   target.header.uuid, target.address, Verdict(NONE, "none", None, "", binding.o2), "",
                   target.cipher or None, target.ivmode or None, target.sector_size, target.key_bytes or None)
    if candidate is None:
        row.detail = "resident LUKS header @%#x; %s" % (target.address, binding.o2[1])
        if binding.untried:
            row.detail += "; %d candidate key(s) not tried (cap %d)" % (binding.untried, NOSYM_MAX_O2_TRIES)
        return row
    row.address, row.driver = candidate.addresses[0], candidate.layout
    row.verdict = Verdict(PROVEN, proof_label(_o1_of(candidate), [("O2", "luks-digest")]), binding.key,
                          NOSYM_SOURCE, binding.o2, _NO_PAGE_CACHE)
    row.detail = _candidate_detail(candidate)
    if binding.key != candidate.key:
        row.detail += "; O2 settled the half order (swapped)"
    return row


_NOSYM_CIPHER = {"xts": ("xts(aes)", None), "essiv": ("essiv(cbc(aes),%s)", "essiv:%s")}


def candidate_row(number: int, candidate: aes_scan.Candidate) -> NosymRow:
    """The row of a paired candidate no resident LUKS header accepted: never proven."""
    cipher, iv = _NOSYM_CIPHER[candidate.kind]
    hash_name = candidate.extra.get("hash", "")
    verdict = Verdict(UNVERIFIED, NOSYM_UNVERIFIED, candidate.key, NOSYM_SOURCE,
                      ("n/a", "no resident LUKS header accepted this key", None), _NO_PAGE_CACHE)
    return NosymRow("nosym-%s-%d" % (candidate.kind, number), "", candidate.addresses[0], verdict,
                    _candidate_detail(candidate), cipher % hash_name if "%s" in cipher else cipher,
                    iv % hash_name if iv else None, None, len(candidate.key), candidate.layout)


def nosym_rows(bindings: Sequence[Binding], paired: Sequence[aes_scan.Candidate]) -> List[NosymRow]:
    """Proven/none rows per LUKS header, then every paired candidate not bound to one."""
    rows = [binding_row(b) for b in bindings]
    bound = {key for b in bindings if b.candidate for key in (b.key, b.candidate.key)}
    leftovers = [c for c in paired if c.key not in bound]
    return rows + [candidate_row(n, c) for n, c in enumerate(leftovers, 1)]


def collect(context: Any, physical: Any, byteorder: str = "little", max_bytes: int = 0,
            progress: Optional[Callable] = None) -> Tuple[List[NosymRow], Dict[str, Any]]:
    """``(rows, summary)`` of the nosymbols mode on ``physical``."""
    started = time.monotonic()
    scan = scan_physical(context, physical, byteorder, max_bytes, progress)
    scanned = time.monotonic() - started
    paired, singles = aes_scan.build_candidates(scan.schedules, nosym_xts_layouts())
    reader = SafeReader(physical, 8, byteorder)
    index = build_luks_index(reader.read, scan.luks_hits, None)
    bindings = [bind_luks(index, target, paired, singles) for target in luks_targets(index)]
    for binding in bindings:
        if binding.untried:
            vollog.warning("LUKS %s: %d candidate keys not tried (cap %d PBKDF2 runs)",
                           binding.target.uuid_hex, binding.untried, NOSYM_MAX_O2_TRIES)
    kinds = [c.kind for c in paired]
    summary = {
        "layer": physical.name, "backend": scan.backend, "bytes": scan.size, "seconds": scanned,
        "schedules": len(scan.schedules), "xts": kinds.count("xts"), "essiv": kinds.count("essiv"),
        "singles": len(singles), "luks": len(bindings),
        "pbkdf2": sum(b.tries for b in bindings), "total_seconds": time.monotonic() - started,
    }
    vollog.info("--nosymbols: %s", summary_text(summary))
    return nosym_rows(bindings, paired), summary


# --------------------------------------------------------------------------- output


def summary_text(s: Dict[str, Any]) -> str:
    return ("scanned %d MiB of %s in %.1f s (%s): %d AES schedules, %d xts + %d essiv pairs, "
            "%d unpaired keys; %d resident LUKS UUIDs, %d PBKDF2 runs; %.1f s total"
            % (s["bytes"] >> 20, s["layer"], s["seconds"], s["backend"], s["schedules"], s["xts"],
               s["essiv"], s["singles"], s["luks"], s["pbkdf2"], s["total_seconds"]))


def _verbose_tail(status: str, driver: Any, detail: str, o2: Tuple, o3: Tuple) -> List[Any]:
    return [status, driver, detail, "%s: %s" % (o2[0], o2[1]) if o2[1] else o2[0],
            "%s: %s" % (o3[0], o3[1]) if o3[1] else o3[0]]


def row_values(row: NosymRow, verbose: bool) -> Tuple:
    """``row`` in the plugin's columns (``DmCrypt._columns``)."""
    na = renderers.NotApplicableValue()
    key = row.verdict.key
    values = [row.name, row.uuid or na, na, na, row.cipher or na, row.iv or na, row.sector_size or na, na,
              row.key_size or na, key.hex() if key else na, row.verdict.source if key else na,
              row.verdict.oracle, format_hints.Hex(row.address)]
    if verbose:
        values += _verbose_tail(row.verdict.status, row.driver or na, row.detail, row.verdict.o2, row.verdict.o3)
    return tuple(values)


def mode_values(summary: Dict[str, Any], verbose: bool) -> Tuple:
    """The leading ``mode: nosymbols`` row: what was scanned, how, and how long it took."""
    na = renderers.NotApplicableValue()
    text = summary_text(summary)
    values = ["mode: nosymbols", na, na, na, na, na, na, summary["layer"], na, na, text, "n/a", na]
    if verbose:
        values += _verbose_tail("mode", summary["backend"], text, ("n/a", "", None), O3_NA)
    return tuple(values)


def json_entry(row: NosymRow) -> Dict[str, Any]:
    """``row`` in the ``--export json`` report shape of the walk."""
    verdict, key = row.verdict, row.verdict.key
    return {
        "name": row.name, "uuid": row.uuid, "dm": "", "crypt_config": row.address, "cipher": row.cipher,
        "key_hex": key.hex() if key else None, "status": verdict.status,
        "source": verdict.source if key else None, "oracle": verdict.oracle,
        "o2": {"verdict": verdict.o2[0], "detail": verdict.o2[1]},
        "o3": {"verdict": verdict.o3[0], "detail": verdict.o3[1], "evidence": verdict.o3[2]},
        "dmsetup": None, "detail": row.detail,
    }
