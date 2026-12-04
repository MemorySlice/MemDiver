"""Recipe v2 for Android Scudo blocks: ``scudo_block`` sites learned from verified hits.

The Scudo method (``search-reduce`` with ``method=scudo``) lines blocks up by allocator
signature, and brute force verifies keys in the REFERENCE dump. A positional byte pattern
cannot describe such a key: Scudo shuffles block order and region bases on every run. What
stays fixed for one app build and ABI is the block kind (class, origin, requested size)
and the key's offset inside the block. This module learns exactly those, per verified hit:

1. **Block.** ``candidates.json`` row ``hit.region_index`` gives the block's user pointer
   (``chunk_va``, else ``va``), the run's offset inside the block (``chunk_offset``) and the
   signature. The reference dump is re-read: the 6 cookie-free header bytes at
   ``user - 16`` must equal the signature's needle and the key bytes must sit at the
   learned offset, else the hit is dropped with ``scudo.plugin.hit_not_in_block``.
2. **Site.** Hits that share ``(class, origin, size, offset, length)`` make one key of one
   site. The label is ``c<class>:o<origin>:s<size>#0x<offset>``.
3. **Memory proof.** Each memory-only chain of the ``derived-state`` oracle runs on the
   reference key over the reference memory. Every chain that proves the key joins the
   label's oracle list (``label_oracles``). The mapping names that hold the derived state
   become the site's ``proof_mappings``: the plugin reads them first. A site whose key no
   chain proves keeps its candidates as ``unverified`` (``scudo.plugin.no_memory_proof``).
   The proof reads at most ``FIND_MAX_BYTES``, in the plugin's order: the Scudo heap,
   then the other anonymous memory, then file-backed memory (:func:`proof_runs`). A read
   the cap stopped adds ``scudo.plugin.proof_read_capped``.

Only the reference decides signature, offset and chains, so every other dump of the run
is held-out data for the plugin's test (``app.pipeline.emit_scudo``). The optional byte
mask (:func:`learn_mask`) only ranks blocks; the plugin never drops a block for it.

Key bytes never enter the recipe: the provenance records ``key_id`` only.
"""

from __future__ import annotations

import bisect
import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import (Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence,
                    Tuple, Union)

from memdiver.architect.vol3_recipe import (
    SCUDO_BLOCK_MAX_BLOCKS,
    Decoder,
    Locator,
    OracleSpec,
    PluginRecipe,
    RecipeError,
    _class_name_for,
    key_id,
)
from memdiver.heap.allocators.scudo_header import (
    SCUDO_HEADER_SIZE,
    SCUDO_PRIMARY_MAPPING,
    scudo_header_needle,
    scudo_parse_signature,
    scudo_read_tiers,
    scudo_signature,
    scudo_split_runs,
    scudo_tiered_runs,
)

logger = logging.getLogger("memdiver.architect.vol3_recipe_scudo")

SCUDO_RECIPE_VERSION = "0.1.0"
GENERATOR = "memdiver.architect.vol3_recipe_scudo"
#: Memory-only ``derived-state`` chains tried on each reference key, in this order
#: (the plugin also verifies in this order within a label). ``hkdf-sha256`` is left out:
#: its default infos are gocryptfs's, which no Android TLS or VPN stack derives.
MEMORY_CHAINS: Tuple[str, ...] = ("aes", "tls13-sha256", "tls13-sha384", "ovpn-epoch",
                                  "hmac-sha256")
#: Diagnostic codes.
HIT_NOT_IN_BLOCK = "scudo.plugin.hit_not_in_block"
NO_MEMORY_PROOF = "scudo.plugin.no_memory_proof"
NO_SITES = "scudo.plugin.no_sites"
PROOF_READ_CAPPED = "scudo.plugin.proof_read_capped"
#: Bytes of the reference the memory proof reads: ``engine.oracle_memory.FIND_MAX_BYTES``,
#: the plugin's cap too (a test pins them). Read at call time, so a test can lower it.
PROOF_READ_BYTES = 1 << 30

PathOrData = Union[str, Path, Mapping[str, Any]]


@dataclass(frozen=True)
class HitBlock:
    """One verified hit, mapped back to the Scudo block that holds it."""

    hit_index: int
    key: bytes
    signature: str
    class_id: int
    origin: int
    size: int
    user_va: int
    key_offset: int

    @property
    def key_length(self) -> int:
        return len(self.key)

    @property
    def label(self) -> str:
        return site_label(self.class_id, self.origin, self.size, self.key_offset)

    @property
    def site_key(self) -> Tuple[int, int, int]:
        return (self.class_id, self.origin, self.size)


@dataclass
class ScudoSite:
    """One block kind of the plugin: the keys it holds and how they are proven."""

    class_id: int
    origin: int
    size: int
    keys: List[Dict[str, Any]] = field(default_factory=list)
    chains: Dict[str, List[str]] = field(default_factory=dict)
    proof_mappings: List[str] = field(default_factory=list)
    mask: Optional[str] = None

    @property
    def signature(self) -> str:
        return scudo_signature(self.class_id, self.origin, self.size)

    def to_params(self) -> Dict[str, Any]:
        """The site as the ``scudo_block`` locator's template reads it."""
        return {"signature": self.signature, "class_id": self.class_id,
                "origin": self.origin, "size": self.size, "state": 1,
                "keys": [dict(k) for k in self.keys], "mask": self.mask,
                "proof_mappings": list(self.proof_mappings)}

    def summary(self) -> Dict[str, Any]:
        """A JSON-safe description without key bytes (run summaries, reports)."""
        return {"signature": self.signature,
                "keys": [{"label": k["label"], "offset": k["offset"], "length": k["length"],
                          "chains": list(self.chains.get(k["label"], ()))}
                         for k in self.keys],
                "proof_mappings": list(self.proof_mappings),
                "mask_static_bytes": (sum(1 for t in self.mask.split() if t != "??")
                                      if self.mask else 0)}


def site_label(class_id: int, origin: int, size: int, offset: int) -> str:
    """``c<class>:o<origin>:s<size>#0x<offset>``: a valid recipe label (no ``+``)."""
    return "c%d:o%d:s%d#0x%x" % (class_id, origin, size, offset)


def _load_json(value: PathOrData) -> Dict[str, Any]:
    if isinstance(value, Mapping):
        return dict(value)
    return json.loads(Path(value).read_text(encoding="utf-8"))


def _diagnostic(code: str, message: str, severity: str = "warning",
                **details: Any) -> Dict[str, Any]:
    return {"code": code, "severity": severity, "message": message, "details": details}


# --------------------------------------------------------------------------- 1. blocks

def _hit_row(candidates: Mapping[str, Any], hit: Mapping[str, Any]
             ) -> Optional[Mapping[str, Any]]:
    """The candidates row of *hit*: ``region_index`` first, else the row holding its offset."""
    regions = candidates.get("regions") or []
    index = hit.get("region_index")
    if isinstance(index, int) and 0 <= index < len(regions):
        row = regions[index]
        if row["offset"] <= int(hit["offset"]) < row["offset"] + row["length"]:
            return row
    offset = int(hit["offset"])
    for row in regions:
        if row["offset"] <= offset < row["offset"] + row["length"]:
            return row
    return None


def blocks_from_hits(candidates: PathOrData, hits: PathOrData
                     ) -> Tuple[List[HitBlock], List[Dict[str, Any]]]:
    """Map every verified hit to its block (no dump access); ``(blocks, diagnostics)``."""
    cand, hit_doc = _load_json(candidates), _load_json(hits)
    if not str(cand.get("source", "")).startswith("search-reduce:scudo"):
        raise RecipeError("candidates.json is not from the Scudo method "
                          f"(source {cand.get('source')!r})")
    blocks: List[HitBlock] = []
    diagnostics: List[Dict[str, Any]] = []
    for index, hit in enumerate(hit_doc.get("hits") or []):
        if not hit.get("verified", True):
            continue
        key = bytes.fromhex(str(hit["key_hex"]))
        row = _hit_row(cand, hit)
        if row is None:
            diagnostics.append(_diagnostic(
                HIT_NOT_IN_BLOCK, f"hit {index} lies in no candidates row", hit=index))
            continue
        delta = int(hit["offset"]) - int(row["offset"])
        user_va = int(str(row.get("chunk_va") or row["va"]), 16)
        if row.get("chunk_va") is None:
            user_va -= int(row.get("chunk_offset") or 0)  # an unrefined row starts at user + 0
        key_offset = int(row.get("chunk_offset") or 0) + delta
        class_id, origin, size = scudo_parse_signature(row["signature"])
        if key_offset < 0 or key_offset + len(key) > size:
            diagnostics.append(_diagnostic(
                HIT_NOT_IN_BLOCK, f"hit {index}: key [{key_offset}, +{len(key)}) is outside "
                f"the {size}-byte block {row['signature']}", hit=index))
            continue
        blocks.append(HitBlock(index, key, scudo_signature(class_id, origin, size),
                               class_id, origin, size, user_va, key_offset))
    return blocks, diagnostics


def check_blocks(source: Any, blocks: Sequence[HitBlock]
                 ) -> Tuple[List[HitBlock], List[Dict[str, Any]]]:
    """Keep the blocks whose header needle and key bytes the reference dump confirms."""
    kept, diagnostics = [], []
    for block in blocks:
        header = _read_va(source, block.user_va - SCUDO_HEADER_SIZE, 8)
        needle = scudo_header_needle(block.class_id, block.origin, block.size)
        key = _read_va(source, block.user_va + block.key_offset, block.key_length)
        if header is None or header[:len(needle)] != needle or key != block.key:
            why = ("header unreadable" if header is None else
                   "header does not match" if header[:len(needle)] != needle else
                   "key bytes differ")
            diagnostics.append(_diagnostic(
                HIT_NOT_IN_BLOCK, f"hit {block.hit_index}: {why} at block "
                f"{block.user_va - SCUDO_HEADER_SIZE:#x} ({block.signature})",
                hit=block.hit_index))
            continue
        kept.append(block)
    return kept, diagnostics


def _read_va(source: Any, va: int, length: int) -> Optional[bytes]:
    """*length* captured bytes at *va* of an ``MslDumpSource``, or ``None``."""
    offset = source.va_to_vas_offset(va)
    last = source.va_to_vas_offset(va + length - 1)
    if offset is None or last is None or last - offset != length - 1:
        return None
    return bytes(source.read_range(offset, length, view="vas"))


# --------------------------------------------------------------------------- 3. memory proof

def mapping_names(source: Any) -> List[Tuple[int, int, str]]:
    """``[(start, end, name)]`` of the dump's VAS map (empty without one)."""
    reader = source.get_reader()
    vas = reader.effective_vas_map() if reader is not None else None
    if vas is None:
        return []
    return sorted((int(e.base_addr), int(e.base_addr + e.region_size), str(e.mapped_path or ""))
                  for e in vas.entries)


def _name_at(maps: Sequence[Tuple[int, int, str]], address: int) -> Optional[str]:
    for start, end, name in maps:
        if start <= address < end:
            return name
    return None


@dataclass
class ProofRead:
    """How much of the reference the memory proof read, and whether the cap stopped it."""

    total: int = 0
    heap: int = 0
    read: int = 0
    capped: bool = False

    def diagnostics(self) -> List[Dict[str, Any]]:
        """One ``proof_read_capped`` diagnostic when the cap stopped the read."""
        if not self.capped:
            return []
        heap_read = self.read >= self.heap
        what = ("It read the whole Scudo heap first, so only other memory was left out"
                if heap_read else
                "It did not read the whole Scudo heap, so a derived state there can be missed")
        return [_diagnostic(
            PROOF_READ_CAPPED,
            f"the memory proof read {self.read} of {self.total} bytes of the reference, "
            f"the cap is {PROOF_READ_BYTES}. {what}.",
            severity="info" if heap_read else "warning",
            read=self.read, total=self.total, heap=self.heap, cap=PROOF_READ_BYTES)]


def proof_runs(source: Any, maps: Sequence[Tuple[int, int, str]],
               read: ProofRead) -> Iterator[Tuple[int, bytes]]:
    """``(va, bytes)`` of *source* in the plugin's read order, up to :data:`PROOF_READ_BYTES`.

    The order is ``scudo_read_tiers``: the Scudo heap first, then the other anonymous
    memory, then file-backed memory. In address order a large app fills the cap with
    its ART heap and apk before the Scudo heap, where the derived state lives. *read*
    records the bytes read, the bytes in all and in the heap, and whether the cap
    stopped the read.
    """
    tiers = scudo_read_tiers([(start, end, name, name.startswith("/"))
                              for start, end, name in maps],
                             set(), {SCUDO_PRIMARY_MAPPING})
    pieces, read_piece = _source_pieces(source)
    order = scudo_tiered_runs(pieces, tiers)
    read.total = sum(length for _start, length in order)
    heap, _rest = scudo_split_runs(pieces, tiers[0] + tiers[1])
    read.heap = sum(length for _start, length in heap)
    cap = PROOF_READ_BYTES
    for start, length in order:
        take = min(length, cap - read.read)
        if take < length:
            read.capped = True
        if take <= 0:
            return
        data = read_piece(start, take)
        read.read += take
        yield start, data


def _source_pieces(source: Any) -> Tuple[List[Tuple[int, int]], Callable[[int, int], bytes]]:
    """``([(va, length)], read(va, length))`` of *source*'s captured runs.

    A Memory Slice source lists its runs without reading them (``captured_runs``), so
    only the pieces the proof takes are read. Other sources are read once, in full."""
    table = getattr(source, "captured_runs", None)
    if callable(table):
        runs = sorted(table())
        starts = [va for va, _avail, _vas in runs]

        def read_msl(start: int, length: int) -> bytes:
            va, _avail, vas = runs[bisect.bisect_right(starts, start) - 1]
            return bytes(source.read_range(vas + start - va, length, view="vas"))
        return [(va, avail) for va, avail, _vas in runs], read_msl
    from memdiver.engine.oracle_memory import source_runs

    data = sorted(source_runs(source))
    data_starts = [va for va, _data in data]

    def read_data(start: int, length: int) -> bytes:
        va, run = data[bisect.bisect_right(data_starts, start) - 1]
        return run[start - va:start - va + length]
    return [(va, len(run)) for va, run in data], read_data


def prove_from_memory(ctx: Dict[str, Any], key: bytes, key_va: int,
                      maps: Sequence[Tuple[int, int, str]],
                      chains: Sequence[str] = MEMORY_CHAINS) -> Tuple[List[str], List[str]]:
    """``(chains that prove key, mapping names holding the derived state)``.

    *ctx* is an ``engine.oracle_memory.oracle_context`` over the reference memory.
    """
    from memdiver.engine.oracle_memory import verify_with
    from memdiver.oracles import get_format

    module = get_format("derived-state")
    proven, names = [], []
    for chain in chains:
        oracle = module.build_oracle({"chain": chain}, b"")
        if len(key) not in oracle.candidate_lengths:
            continue
        verdict = verify_with("derived-state", {"chain": chain}, key, ctx, offset=key_va)
        if not verdict.proven:
            continue
        proven.append(chain)
        try:
            needles = oracle._needles(key)
        except ValueError:
            needles = []
        for _encoding, needle in needles:
            for address in ctx["find"](needle):
                if key_va <= address < key_va + len(key):
                    continue
                name = _name_at(maps, address)
                if name is not None and name not in names:
                    names.append(name)
    return proven, names


# --------------------------------------------------------------------------- 2. sites

def build_sites(blocks: Sequence[HitBlock],
                proofs: Mapping[int, Tuple[List[str], List[str]]]) -> List[ScudoSite]:
    """One site per block kind; one key per distinct ``(offset, length)``.

    *proofs* maps ``hit_index`` to ``prove_from_memory``'s result. A label keeps every
    chain that proved one of its reference keys, in :data:`MEMORY_CHAINS` order.
    """
    sites: Dict[Tuple[int, int, int], ScudoSite] = {}
    for block in sorted(blocks, key=lambda b: (b.site_key, b.key_offset, b.key_length)):
        site = sites.setdefault(block.site_key, ScudoSite(*block.site_key))
        label = block.label
        if not any(k["label"] == label and k["length"] == block.key_length for k in site.keys):
            site.keys.append({"offset": block.key_offset, "length": block.key_length,
                              "label": label})
        chains, names = proofs.get(block.hit_index, ([], []))
        merged = set(site.chains.get(label, [])) | set(chains)
        if merged:
            site.chains[label] = [c for c in MEMORY_CHAINS if c in merged]
        site.proof_mappings.extend(n for n in names if n not in site.proof_mappings)
    return [sites[key] for key in sorted(sites)]


def no_proof_diagnostics(sites: Sequence[ScudoSite]) -> List[Dict[str, Any]]:
    """One ``no_memory_proof`` warning per key label no chain proved."""
    return [_diagnostic(NO_MEMORY_PROOF,
                        f"no memory-only chain proved the reference key of {k['label']}: its "
                        f"candidates stay unverified (no derived state found beside it)",
                        label=k["label"])
            for site in sites for k in site.keys if not site.chains.get(k["label"])]


def recipe_from_sites(sites: Sequence[ScudoSite], *, name: str,
                      description: str = "",
                      provenance: Optional[Mapping[str, Any]] = None,
                      max_blocks: int = SCUDO_BLOCK_MAX_BLOCKS) -> PluginRecipe:
    """The ``scudo_block`` recipe of *sites*, each proven label with its oracle list."""
    if not sites:
        raise RecipeError("no Scudo site to put into a plugin")
    label_oracles: Dict[str, Tuple[OracleSpec, ...]] = {}
    for site in sites:
        for label, chains in site.chains.items():
            label_oracles[label] = tuple(OracleSpec("derived-state", {"chain": c})
                                         for c in chains)
    first = next(iter(label_oracles.values()), ())
    key_length = max(int(k["length"]) for site in sites for k in site.keys)
    locator = Locator("scudo_block", {
        "sites": [site.to_params() for site in sites],
        "mapping_names": [SCUDO_PRIMARY_MAPPING],
        "fallback": "anonymous",
        "max_blocks": int(max_blocks),
    })
    signatures = ", ".join(site.signature for site in sites)
    return PluginRecipe(
        name=name, class_name=_class_name_for(name),
        description=description or f"MemDiver Scudo-block plugin ({signatures})",
        locators=(locator,), decoder=Decoder(0, key_length),
        oracle=first[0] if first else None, provenance=dict(provenance or {}),
        label_oracles=label_oracles)


# --------------------------------------------------------------------------- mask

def learn_mask(instances: Sequence[bytes], size: int,
               wildcard: Sequence[Sequence[Tuple[int, int]]] = ()) -> Optional[str]:
    """Token mask over *size* user bytes: a byte equal in every instance stays literal.

    *wildcard* holds, per instance, ``(start, length)`` spans that never become literal
    (the keys, pointer words, key-derived material). ``None`` with fewer than two
    instances: one block cannot tell a constant from a value.
    """
    usable = [bytes(data[:size]) for data in instances if data is not None and len(data) >= size]
    if len(usable) < 2:
        return None
    blocked = [False] * size
    for spans in wildcard:
        for start, length in spans:
            for index in range(max(0, start), min(size, start + length)):
                blocked[index] = True
    first = usable[0]
    tokens = []
    for index in range(size):
        literal = not blocked[index] and all(data[index] == first[index] for data in usable)
        tokens.append("%02x" % first[index] if literal else "??")
    return " ".join(tokens)


# --------------------------------------------------------------------------- learner

def dump_scope(source: Any) -> Dict[str, Any]:
    """``{arch, exe_path}`` of an ``.msl``: what the plugin compares at run time."""
    reader = source.get_reader()
    scope: Dict[str, Any] = {}
    try:
        from memdiver.msl.enums import ArchType
        scope["arch"] = ArchType(reader.file_header.arch_type).name.lower()
    except (ImportError, ValueError, AttributeError):
        pass
    try:
        identities = reader.collect_process_identity()
        if identities and identities[0].exe_path:
            scope["exe_path"] = str(identities[0].exe_path)
    except AttributeError:
        pass
    return scope


def recipe_from_scudo_hits(
    reference_path: Union[str, Path],
    hits: PathOrData,
    candidates: PathOrData,
    *,
    name: str = "memdiver_scudo",
    description: str = "",
    key_material: Optional[Dict[str, Any]] = None,
    opener: Optional[Callable[..., Any]] = None,
    chains: Sequence[str] = MEMORY_CHAINS,
    masks: Optional[Mapping[str, str]] = None,
    max_blocks: int = SCUDO_BLOCK_MAX_BLOCKS,
    sites: Optional[Sequence[ScudoSite]] = None,
    key_ids: Sequence[str] = (),
) -> Tuple[PluginRecipe, Dict[str, Any]]:
    """Learn the ``scudo_block`` recipe from a Scudo run's reference hits.

    Returns ``(recipe, extras)``; ``extras`` holds ``sites`` (the :class:`ScudoSite` list),
    ``blocks`` (the confirmed :class:`HitBlock` list), ``scope`` and ``diagnostics``.
    *masks* (``{signature: tokens}``) adds a learned mask per site. *sites* re-renders
    already-learned sites (e.g. after the mask pass) without reading the dump again.
    """
    from memdiver.core.dump_source import open_dump
    from memdiver.engine.oracle_memory import oracle_context

    opener = opener or open_dump
    diagnostics: List[Dict[str, Any]] = []
    with opener(Path(reference_path), **(key_material or {})) as source:
        scope = dump_scope(source)
        if sites is None:
            blocks, found = blocks_from_hits(candidates, hits)
            diagnostics.extend(found)
            blocks, found = check_blocks(source, blocks)
            diagnostics.extend(found)
            proofs: Dict[int, Tuple[List[str], List[str]]] = {}
            if blocks:
                maps = mapping_names(source)
                read = ProofRead()
                ctx = oracle_context(runs=proof_runs(source, maps, read))
                for block in blocks:
                    proofs[block.hit_index] = prove_from_memory(
                        ctx, block.key, block.user_va + block.key_offset, maps, chains)
                diagnostics.extend(read.diagnostics())
            sites = build_sites(blocks, proofs)
            keys = [block.key for block in blocks]
        else:
            blocks, keys = [], []
    ids = sorted(set(key_ids) | {key_id(k) for k in keys})
    sites = [site for site in sites]
    if not sites:
        diagnostics.append(_diagnostic(NO_SITES, "no verified hit lies in a Scudo block: "
                                       "nothing to put into a plugin", severity="error"))
        raise RecipeError("no verified hit lies in a Scudo block")
    for site in sites:
        if masks and site.signature in masks:
            site.mask = masks[site.signature]
    diagnostics.extend(no_proof_diagnostics(sites))
    provenance = {
        "generator": GENERATOR, "version": SCUDO_RECIPE_VERSION,
        "reference_dump": Path(reference_path).name, "scope": scope,
        "sites": [site.summary() for site in sites],
    }
    if ids:
        provenance["key_id_sha256"] = ids
    recipe = recipe_from_sites(sites, name=name, description=description,
                               provenance=provenance, max_blocks=max_blocks)
    return recipe, {"sites": sites, "blocks": blocks, "scope": scope, "key_ids": ids,
                    "diagnostics": diagnostics}


__all__ = [
    "GENERATOR", "HIT_NOT_IN_BLOCK", "HitBlock", "MEMORY_CHAINS", "NO_MEMORY_PROOF",
    "NO_SITES", "PROOF_READ_BYTES", "PROOF_READ_CAPPED", "ProofRead", "SCUDO_RECIPE_VERSION",
    "ScudoSite", "blocks_from_hits", "build_sites", "check_blocks", "dump_scope",
    "learn_mask", "mapping_names", "proof_runs", "prove_from_memory",
    "recipe_from_scudo_hits", "recipe_from_sites", "site_label",
]
