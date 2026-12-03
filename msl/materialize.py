"""Region-filtered rewrite ("materialize") of an existing ``.msl``.

:func:`materialize_msl` copies an open ``.msl`` into a new file that holds
only the MEMORY_REGION blocks a selection keeps. An encrypted source (opened
with its key material) yields a copy re-encrypted under the same key wrapping
with a fresh nonce. To write plaintext, explicitly select that mode.
The rewrite handles metadata and extensions as follows:

* file header identity — ``dump_uuid``, timestamp, clock source, os/arch/pid
  and the IMPORTED / INVESTIGATION flags are kept as in the source (a live
  capture stays a live capture; the rewrite is recorded in provenance, not by
  flipping IMPORTED);
* other non-region capture blocks are copied with their stored payload, flags, block
  UUID and parent UUID, so parent references between copied blocks
  (Module Entry -> Module List Index, tables -> System Context, continuation
  -> parent) stay valid without remapping;
* KEY_HINT blocks are re-created against the new region UUIDs (located by
  virtual address); hints into excluded regions are dropped and counted;
* a fresh, complete VAS_MAP replaces every source VAS_MAP: the entries of
  the source's *effective* map (spec 5.8: the last one in file order,
  including maps in verified extension / sealed segments, see
  :meth:`MslReader.effective_vas_map`) plus every source region it does not
  cover, kept or excluded. Capture-segment VAS_MAP blocks are not copied and
  the VAS_MAP blocks of re-emitted or folded segments are skipped (counted in
  ``superseded_vas_maps``), so the fresh map stays the copy's effective one;
  when the source's mapping names are trusted the copy's note carries
  ``region_names=1`` so they stay so (a live memslicer capture gains
  provenance here, see :func:`import_preview.msl_classification_context`);
* one IMPORT_PROVENANCE records the rewrite (see :func:`_provenance_note`);
* END_OF_CAPTURE is recomputed by the writer; every *verified* source
  extension segment (spec 4.6, e.g. the POINTER_GRAPH segment) is re-emitted
  block by block with its block identities, flags and on-disk payloads
  intact under the source segment's producer, closed by a fresh
  End-of-Extension block re-chained after the new EoC. Unverified or
  unterminated source segments (trailing data) are dropped and counted; a
  verified segment that held only superseded VAS maps is omitted (not
  counted as dropped);
* every verified *sealed* source segment (spec 10.8) is folded into an
  ordinary extension segment after them, in SegIndex order, keeping its
  blocks, producer and WrittenAt: re-chained in a plaintext copy, inside
  the new primary ciphertext (zero PrevHash) in a re-encrypted one. The
  copy carries no sealed segments; unverified sealed bytes are trailing
  data and never copied. A sealed segment holding only superseded VAS maps
  is not folded. The provenance note records the fold
  (``sealed_segments_folded=N``, only when N > 0).

Region bytes are streamed from the source mmap; a compressed (or
continuation-merged) source region is decoded one block at a time.
"""

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Sequence

from .decoders import (decode_end_of_capture, decode_import_provenance,
                       decode_key_hint, decode_memory_region)
from .enums import (BlockFlag, BlockType, HeaderFlag, SourceFormat, TagStatus,
                    VasNameSource)
from .import_preview import (_module_for, _msl_modules,
                             msl_classification_context, msl_region_infos)
from .hashing import integrity_hasher_factory
from .integrity import verify_extension_segments
from .page_map import count_captured_pages
from .source_format import (effective_source_format, origin_note_field,
                            strip_origin_fields, wire_source_format)
from .region_select import (DROPPED_KEY_HINTS_KEY, MATERIALIZED_KEY,
                            ORIG_EOC_HASH_KEY, REGION_NAMES_NOTE, RegionInfo,
                            join_provenance_note)
from .types import (MslBlockHeader, MslEndOfCapture, MslImportProvenance,
                    MslMemoryRegion, MslParseError, MslVasEntry)
from .writer import (CapBit, ExtensionBlock, MslEncryptionConfig, MslWriter,
                     build_import_provenance_payload, pinned_default_hash_algo)

logger = logging.getLogger("memdiver.msl.materialize")

_DECODE_ERRORS = (MslParseError, ValueError, IndexError, OverflowError)
# Capability bits the writer recomputes from what it actually emits.
_RECOMPUTED_CAPS = CapBit.MEMORY_REGIONS | CapBit.CRYPTO_HINTS
# Blocks the rewrite re-creates instead of copying.
_RECREATED_TYPES = frozenset({BlockType.KEY_HINT, BlockType.VAS_MAP,
                              BlockType.IMPORT_PROVENANCE,
                              BlockType.END_OF_CAPTURE})
# Segment blocks never re-emitted: the terminator is rebuilt by the writer,
# VAS maps are superseded by the fresh map (spec 5.8).
_SEGMENT_SKIPPED_TYPES = frozenset({BlockType.END_OF_EXTENSION,
                                    BlockType.VAS_MAP})
# Provenance note key: sealed source segments folded into ordinary ones.
SEALED_FOLDED_KEY = "sealed_segments_folded"


@dataclass
class StoredRegion:
    """One MEMORY_REGION block of a source ``.msl`` plus its classification."""

    header: MslBlockHeader
    region: MslMemoryRegion
    info: RegionInfo


@dataclass
class MaterializeStats:
    """What :func:`materialize_msl` wrote.

    ``dropped_extension_segments`` counts source segments that were not
    re-emitted because they failed verification or were unterminated (or,
    verified, had no block at all). A verified segment omitted because it
    held only VAS maps is not "dropped": its maps are represented in the
    fresh VAS_MAP and counted in ``superseded_vas_maps``, the number of
    VAS_MAP blocks skipped in verified in-stream and sealed segments.
    """

    regions_written: int = 0
    key_hints_written: int = 0
    dropped_key_hints: int = 0
    extension_segments_written: int = 0
    dropped_extension_segments: int = 0
    sealed_segments_folded: int = 0
    superseded_vas_maps: int = 0


def stored_regions(reader, source_format: Optional[int]) -> List[StoredRegion]:
    """Every decodable MEMORY_REGION block, classified like the preview does.

    Mirrors :meth:`MslReader.iter_region_headers` (continuations skipped,
    malformed blocks skipped), so the order and the classification match
    :func:`import_preview.preview_import` for the same file (trusted VAS_MAP
    names included, see :func:`import_preview.msl_classification_context`).
    """
    modules = _msl_modules(reader)
    _, names, _ = msl_classification_context(reader)
    out: List[StoredRegion] = []
    for hdr in reader._iter_raw_block_headers():
        if not _is_region_head(hdr):
            continue
        try:
            region = decode_memory_region(hdr, reader._region_head(hdr),
                                          reader._byte_order)
        except _DECODE_ERRORS:
            continue
        captured = count_captured_pages(region.page_intervals) * region.page_size
        raw = (region.base_addr, region.region_size, region.protection,
               region.region_type, captured,
               _module_for(region.base_addr, region.region_size, modules))
        (info,) = msl_region_infos([raw], source_format, names)
        out.append(StoredRegion(hdr, region, info))
    return out


def _is_region_head(hdr: MslBlockHeader) -> bool:
    return (hdr.block_type == BlockType.MEMORY_REGION
            and not hdr.flags & BlockFlag.CONTINUATION)


class _RegionByteSource:
    """``read_chunk`` for one source region's captured-byte stream.

    An uncompressed, self-contained block is served straight from the reader
    buffer (mmap) without copying. A compressed or continued block has no
    random access: its full payload is decoded on first read and released
    after the last byte is served, so at most one such block is resident.
    """

    def __init__(self, reader, stored: StoredRegion):
        self._reader = reader
        self._hdr = stored.header
        region = stored.region
        map_bytes = ((region.num_pages + 3) // 4 + 7) & ~7
        self._data_start = 0x20 + map_bytes
        self.data_len = count_captured_pages(region.page_intervals) * region.page_size
        self._payload: Optional[bytes] = None

    @property
    def _random_access(self) -> bool:
        return not (self._hdr.compressed or self._hdr.flags & BlockFlag.HAS_CHILDREN)

    def __call__(self, offset: int, length: int):
        if self._random_access:
            return self._reader.read_view(
                self._hdr.payload_offset + self._data_start + offset, length)
        if self._payload is None:
            self._payload = self._decoded_payload()
        start = self._data_start + offset
        piece = memoryview(self._payload)[start:start + length]
        if offset + length >= self.data_len:
            self._payload = None  # done with this block
        return piece

    def _decoded_payload(self) -> bytes:
        if not self._hdr.flags & BlockFlag.HAS_CHILDREN:
            return self._reader.read_block_payload(self._hdr)
        for hdr, payload in self._reader.iter_blocks():
            if hdr.block_uuid == self._hdr.block_uuid:
                return payload
        raise ValueError(f"region block {self._hdr.block_uuid} vanished")


class _Materializer:
    """Single-use rewrite of one source ``.msl`` (see module docstring)."""

    def __init__(self, reader, src_path: Path, output_path: Path,
                 regions: Sequence[StoredRegion], keep: Sequence[bool],
                 selection_note: str,
                 encryption: Optional[MslEncryptionConfig] = None):
        self._reader = reader
        self._src_path = Path(src_path)
        self._selection_note = selection_note
        self._regions = list(regions)
        self._keep_by_offset = {r.header.file_offset: k
                                for r, k in zip(self._regions, keep)}
        self._region_by_uuid = {r.header.block_uuid: (r, k)
                                for r, k in zip(self._regions, keep)}
        fh = reader.file_header
        self._header = fh
        self._writer = MslWriter(
            output_path, pid=fh.pid, os_type=fh.os_type,
            arch_type=fh.arch_type,
            imported=bool(fh.flags & HeaderFlag.IMPORTED),
            investigation=bool(fh.flags & HeaderFlag.INVESTIGATION),
            dump_uuid=fh.dump_uuid, timestamp_ns=fh.timestamp_ns,
            clock_source=fh.clock_source, encryption=encryption,
            hash_algo=inherited_hash_algo(fh),
        )
        self._writer.add_capabilities(fh.cap_bitmap & ~_RECOMPUTED_CAPS)
        self._hint_headers: List[MslBlockHeader] = []
        self._provenance: Optional[MslImportProvenance] = None
        self._eoc: Optional[MslEndOfCapture] = None
        # Source names trusted -> the copy keeps them trusted (marker).
        self._names_trusted = msl_classification_context(reader)[1] is not None
        self.stats = MaterializeStats()

    # -- block walk ---------------------------------------------------------

    def run(self) -> MaterializeStats:
        for hdr in self._reader._iter_raw_block_headers():
            self._route(hdr)
        self._add_key_hints()
        self._add_vas_map()
        self._add_provenance()
        self._add_end_and_extensions()
        self._writer.write()
        return self.stats

    def _route(self, hdr: MslBlockHeader) -> None:
        if hdr.block_type == BlockType.MEMORY_REGION:
            self._route_region(hdr)
        elif hdr.block_type in _RECREATED_TYPES:
            self._collect_recreated(hdr)
        else:
            self._copy_raw(hdr)

    def _route_region(self, hdr: MslBlockHeader) -> None:
        if hdr.flags & BlockFlag.CONTINUATION:
            # Merged into its kept parent, or dropped with its excluded one.
            if hdr.parent_uuid not in self._region_by_uuid:
                self._copy_raw(hdr)
            return
        keep = self._keep_by_offset.get(hdr.file_offset)
        if keep is None:
            logger.warning("copying undecodable MEMORY_REGION block at 0x%X "
                           "verbatim", hdr.file_offset)
            self._copy_raw(hdr)
        elif keep:
            self._add_region(self._region_by_uuid[hdr.block_uuid][0])

    def _add_region(self, stored: StoredRegion) -> None:
        region = stored.region
        source = _RegionByteSource(self._reader, stored)
        new_uuid = self._writer.add_memory_region_source(
            region.base_addr, region.region_size, source,
            protection=region.protection, region_type=region.region_type,
            page_size_log2=region.page_size_log2,
            timestamp_ns=region.timestamp_ns,
            page_states=[int(s) for s in region.page_states])
        logger.debug("region 0x%X: %s -> %s", region.base_addr,
                     stored.header.block_uuid, new_uuid)
        self.stats.regions_written += 1

    def _collect_recreated(self, hdr: MslBlockHeader) -> None:
        if hdr.block_type == BlockType.KEY_HINT:
            self._hint_headers.append(hdr)
            return
        if hdr.block_type == BlockType.VAS_MAP:
            return  # superseded by the fresh map (see _add_vas_map)
        payload = self._reader.read_block_payload(hdr)
        bo = self._reader._byte_order
        try:
            if hdr.block_type == BlockType.IMPORT_PROVENANCE:
                if self._provenance is None:
                    self._provenance = decode_import_provenance(hdr, payload, bo)
            elif hdr.block_type == BlockType.END_OF_CAPTURE:
                self._eoc = decode_end_of_capture(hdr, payload, bo)
        except _DECODE_ERRORS as exc:
            logger.warning("dropping malformed %s block at 0x%X: %s",
                           BlockType(hdr.block_type).name, hdr.file_offset, exc)

    def _copy_raw(self, hdr: MslBlockHeader) -> None:
        payload = self._reader.read_bytes(hdr.payload_offset, hdr.payload_length)
        parent = hdr.parent_uuid if hdr.parent_uuid.int else None
        self._writer.add_raw_block(hdr.block_type, payload,
                                   block_uuid=hdr.block_uuid,
                                   parent_uuid=parent, flags=hdr.flags)

    # -- re-created blocks --------------------------------------------------

    def _add_key_hints(self) -> None:
        for hdr in self._hint_headers:
            self._add_key_hint(hdr)
        if self.stats.dropped_key_hints:
            logger.warning("%d key hint(s) referenced excluded regions and "
                           "were dropped", self.stats.dropped_key_hints)

    def _add_key_hint(self, hdr: MslBlockHeader) -> None:
        try:
            hint = decode_key_hint(hdr, self._reader.read_block_payload(hdr),
                                   self._reader._byte_order)
        except _DECODE_ERRORS:
            self._copy_raw_hint(hdr)
            return
        owner = self._region_by_uuid.get(hint.region_uuid)
        if owner is None:
            self._copy_raw_hint(hdr)  # dangling in the source already
            return
        stored, kept = owner
        located = self._writer.region_for_va(
            stored.region.base_addr + hint.region_offset) if kept else None
        if located is None:
            self.stats.dropped_key_hints += 1
            return
        new_uuid, offset = located
        self._writer.add_key_hint(new_uuid, offset, hint.key_length,
                                  hint.key_type, hint.protocol,
                                  confidence=hint.confidence,
                                  key_state=hint.key_state, note=hint.note)
        self.stats.key_hints_written += 1

    def _copy_raw_hint(self, hdr: MslBlockHeader) -> None:
        self._copy_raw(hdr)
        self._writer.add_capabilities(CapBit.CRYPTO_HINTS)
        self.stats.key_hints_written += 1

    def _add_vas_map(self) -> None:
        """Effective source VAS entries plus every source region not covered.

        A malformed source map is skipped by the reader, so an earlier
        well-formed one (or none) is effective instead.
        """
        effective = self._reader.effective_vas_map()
        entries = list(effective.entries) if effective is not None else []
        for stored in self._regions:
            info = stored.info
            if not any(e.base_addr <= info.base_addr < e.base_addr + e.region_size
                       for e in entries):
                entries.append(MslVasEntry(
                    base_addr=info.base_addr, region_size=info.size,
                    protection=info.protection, region_type=info.region_type,
                    mapped_path=info.name or info.module_path or "",
                    name_source=_synthesized_name_source(info)))
        self._writer.add_vas_map(sorted(entries, key=lambda e: e.base_addr))

    def _add_provenance(self) -> None:
        prov = self._provenance
        # Keep the original source_format: stored-region classification
        # depends on it (RAW_DUMP regions stay UNCLASSIFIED).
        # Legacy MemDiver 0x04/0x05 are re-written as 0xFFFF + origin note
        # (spec Table 40); a foreign 0x04/0x05 keeps its code AND its writer.
        effective = (effective_source_format(
            prov.source_format, prov.tool_name, prov.note)
            if prov else SourceFormat.MSL)
        foreign = effective in (SourceFormat.MACOS_CORE, SourceFormat.PROCDUMP)
        source_format = (prov.source_format if prov and (
            foreign or effective is None) else wire_source_format(
                effective or SourceFormat.OTHER))
        tool_name = prov.tool_name if prov and foreign else "memdiver"
        args = dict(source_format=source_format, tool_name=tool_name,
                    orig_file_size=self._src_path.stat().st_size,
                    note=self._provenance_note(), source_path=self._src_path)
        if self._header.flags & HeaderFlag.IMPORTED:
            self._writer.add_import_provenance(**args)
        else:
            # Live capture: Block 0 stays Process Identity, IMPORTED stays
            # clear; the provenance rides along as an ordinary block.
            self._writer.add_raw_block(BlockType.IMPORT_PROVENANCE,
                                       build_import_provenance_payload(**args))

    def _origin_noted(self) -> str:
        """Source note carrying the source's EFFECTIVE origin.

        MSL / REGIONED_RAW: the origin field goes FIRST (the first one wins in
        ``note_origin_format``, so a stale one in the old note is overridden).
        OTHER (e.g. a physical-image process extraction): any stale origin
        field is stripped so the copy keeps reading back as OTHER.
        """
        prov = self._provenance
        note = prov.note if prov else ""
        if prov is None:
            return note
        effective = effective_source_format(
            prov.source_format, prov.tool_name, note)
        if effective in (SourceFormat.MSL, SourceFormat.REGIONED_RAW):
            return join_provenance_note(origin_note_field(effective), note)
        if effective == SourceFormat.OTHER:
            return strip_origin_fields(note)
        return note

    def _writes_msl_origin(self) -> bool:
        """False only when the source's effective origin is OTHER."""
        prov = self._provenance
        return prov is None or effective_source_format(
            prov.source_format, prov.tool_name, prov.note) != SourceFormat.OTHER

    def _provenance_note(self) -> str:
        """``<orig note>; source_format=msl;...; <selection note>`` (last)."""
        parts = [f"{MATERIALIZED_KEY}=1",
                 f"{DROPPED_KEY_HINTS_KEY}={self.stats.dropped_key_hints}"]
        if self._writes_msl_origin():
            parts.insert(0, "source_format=msl")
        if self._names_trusted:
            parts.append(REGION_NAMES_NOTE)
        if self._eoc is not None and any(self._eoc.file_hash):
            parts.append(f"{ORIG_EOC_HASH_KEY}={self._eoc.file_hash.hex()}")
        folded = len(self._foldable_sealed_segments())
        if folded:
            parts.append(f"{SEALED_FOLDED_KEY}={folded}")
        base = join_provenance_note(self._origin_noted(), ";".join(parts))
        return join_provenance_note(base, self._selection_note)

    def _add_end_and_extensions(self) -> None:
        """EoC, every verified source extension segment (spec 4.6), then
        every verified sealed one (spec 10.8) folded in-stream."""
        acq_end = self._eoc.acq_end_ns if self._eoc is not None else None
        self._writer.add_end_of_capture(acq_end_ns=acq_end)
        reports, _ = verify_extension_segments(self._reader)
        verified = {r.index for r in reports if r.verified}
        for seg in self._reader.scan_extension_segments():
            if seg.index in verified:
                self._copy_verified_segment(seg)
            else:
                self._drop_extension_segment(seg)
        self._fold_sealed_segments()

    def _foldable_sealed_segments(self) -> list:
        """Verified sealed source segments with at least one block to copy
        (superseded VAS maps and the terminator do not count)."""
        return [sealed.segment for sealed in self._reader.sealed_segments()
                if _copyable_headers(sealed.segment)]

    def _fold_sealed_segments(self) -> None:
        """Re-emit each verified sealed segment as an ordinary segment."""
        for sealed in self._reader.sealed_segments():
            seg = sealed.segment
            self.stats.superseded_vas_maps += _count_vas_maps(seg)
            if _copyable_headers(seg):
                self._copy_extension_segment(seg, seg.terminator.written_at_ns)
                self.stats.sealed_segments_folded += 1
        if self.stats.sealed_segments_folded:
            logger.info("folded %d sealed extension segment(s) into ordinary "
                        "extension segments", self.stats.sealed_segments_folded)

    # Deprecated name, kept for callers of the pre-1.1 appendix copy.
    _add_end_and_appendix = _add_end_and_extensions

    def _copy_verified_segment(self, seg) -> None:
        """Re-emit verified in-stream *seg* minus its superseded VAS maps."""
        superseded = _count_vas_maps(seg)
        self.stats.superseded_vas_maps += superseded
        if superseded and not _copyable_headers(seg):
            logger.info("omitting extension segment %d at 0x%X: it held only "
                        "superseded VAS map(s)", seg.index, seg.start)
            return
        self._copy_extension_segment(seg)

    def _copy_extension_segment(self, seg,
                                written_at_ns: Optional[int] = None) -> None:
        """Re-emit *seg*'s blocks under its producer (not its terminator,
        nor its VAS maps: the fresh map supersedes them).

        *written_at_ns* keeps the source terminator's WrittenAt (None =
        the writer's own timestamp, as for in-stream segments).
        """
        blocks = [self._extension_block(hdr) for hdr in _copyable_headers(seg)]
        if not blocks:
            self._drop_extension_segment(seg)
            return
        self._writer.add_extension_segment(producer=seg.producer, blocks=blocks,
                                           written_at_ns=written_at_ns)
        self.stats.extension_segments_written += 1

    def _extension_block(self, hdr: MslBlockHeader) -> ExtensionBlock:
        """On-disk payload (still compressed when flagged), identity kept."""
        payload = self._raw_payload(hdr)
        parent = hdr.parent_uuid if hdr.parent_uuid.int else None
        return ExtensionBlock(hdr.block_type, payload, block_uuid=hdr.block_uuid,
                              parent_uuid=parent, flags=hdr.flags)

    def _raw_payload(self, hdr: MslBlockHeader) -> bytes:
        """*hdr*'s stored payload; a sealed block's comes from its plaintext."""
        if not hdr.seal_index:
            return self._reader.read_bytes(hdr.payload_offset, hdr.payload_length)
        buf = self._reader._block_buffer(hdr)
        return bytes(buf[hdr.payload_offset:hdr.payload_offset + hdr.payload_length])

    def _drop_extension_segment(self, seg) -> None:
        state = "unterminated" if not seg.terminated else "unverified"
        logger.warning("dropping %s extension segment %d at 0x%X (%d block(s))",
                       state, seg.index, seg.start, len(seg.headers))
        self.stats.dropped_extension_segments += 1


# Public names for the two building blocks a caller may extend (``samples/build_samples.py`` subclasses
# the materializer to re-write kept regions compressed). The underscore names stay: they are what the
# module itself and its tests use.
RegionByteSource = _RegionByteSource
RegionMaterializer = _Materializer


def _copyable_headers(seg) -> List[MslBlockHeader]:
    """*seg*'s blocks a copy re-emits (see ``_SEGMENT_SKIPPED_TYPES``)."""
    return [hdr for hdr in seg.headers
            if hdr.block_type not in _SEGMENT_SKIPPED_TYPES]


def _count_vas_maps(seg) -> int:
    """VAS_MAP blocks in *seg* (superseded by the copy's fresh map)."""
    return sum(hdr.block_type == BlockType.VAS_MAP for hdr in seg.headers)


def _synthesized_name_source(info: RegionInfo) -> int:
    """NameSource of a VAS entry synthesized from a stored region's info."""
    if info.name:
        return VasNameSource.SOURCE_METADATA  # trusted mapping name
    if info.module_path:
        return VasNameSource.SYNTHESIZED  # derived from module coverage
    return VasNameSource.UNSPECIFIED


def inherited_hash_algo(file_header) -> Optional[int]:
    """The source header's integrity HashAlgo for the copy, or None (writer default).

    A caller-pinned :func:`~.writer.default_hash_algo` block wins (the sample
    builders pin SHA-256 over BLAKE3 corpus sources), and an algorithm that
    cannot be computed here (BLAKE3 without ``blake3``, reserved codes) falls
    back to the writer default rather than failing the materialize.
    """
    if pinned_default_hash_algo() is not None:
        return None
    try:
        integrity_hasher_factory(file_header.hash_algo)
    except ValueError:  # includes HashAlgoUnavailable
        return None
    return int(file_header.hash_algo)


def require_decrypted(reader, name: str) -> None:
    """Raise ``ValueError`` unless *reader* is plaintext or tag-verified."""
    status = reader.tag_status
    if status in (TagStatus.NOT_ENCRYPTED, TagStatus.VALID):
        return
    if reader.backend_hint:
        raise ValueError(f"cannot materialize encrypted .msl {name}: decryption failed "
                         f"({reader.backend_hint}); import without materialize to stage it verbatim")
    if status is TagStatus.CORRUPTED:
        raise ValueError(
            f"cannot materialize encrypted .msl {name}: decryption failed "
            f"(wrong key material or tampered file)")
    raise ValueError(
        f"cannot materialize encrypted .msl {name}: key material required "
        f"(key file, passphrase or KEM private key); import without "
        f"materialize to stage it verbatim")


def output_encryption(reader, decrypt_output: bool
                      ) -> Optional[MslEncryptionConfig]:
    """Encryption for the copy: re-wrap an encrypted source unless opted out."""
    if not reader.file_header.encrypted or decrypt_output:
        return None
    return MslEncryptionConfig.rewrap(reader._rewrap_material())


def materialize_msl(reader, src_path: Path, output_path: Path,
                    regions: Sequence[StoredRegion], keep: Sequence[bool],
                    selection_note: str,
                    decrypt_output: bool = False) -> MaterializeStats:
    """Write an MSL copy that includes the selected memory regions.

    Keep *reader* open while this function streams the data. Pass the
    *regions* returned by :func:`stored_regions` for that reader. Each
    item in *keep* selects the region at the same position. Append
    *selection_note* to the new provenance note.

    An encrypted source requires a verified authentication tag. The copy
    uses the same content key and wrapping with a fresh nonce. Set
    *decrypt_output* to write the selected data as plaintext.
    """
    require_decrypted(reader, Path(src_path).name)
    encryption = output_encryption(reader, decrypt_output)
    return _Materializer(reader, src_path, output_path, regions, keep,
                         selection_note, encryption).run()
