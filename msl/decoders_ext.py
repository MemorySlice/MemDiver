"""Extended block decoders for additional MSL block types.

THREAD_CONTEXT (0x0011) is decoded per spec 1.1 Section 5.7 (Tables 19a/19b):
the layout is normative, matches memslicer's ``write_thread_context`` byte
for byte, and the result is :class:`types.MslThreadContext`.

WARNING — SPECULATIVE LAYOUTS
-----------------------------
The decoders for block types 0x0012 (FILE_DESCRIPTOR), 0x0013
(NETWORK_CONNECTION), 0x0014 (ENVIRONMENT_BLOCK), and 0x0015
(SECURITY_TOKEN) use GUESSED layouts — the Memory Slice Specification
(§4.3, Table 9) RESERVES these type codes and explicitly states that
producers MUST NOT emit them until their payloads are defined in a future
spec version. Conformant MSL files therefore never contain them, and the
layouts below have not been validated against any authoritative reference.

If/when a future spec version defines these block types, re-verify every
decoder in this file against the new spec tables and update both the
layouts and any tests.
Until then, these decoders are latent: `MslReader.collect_*()` methods will
return empty lists on real captures, and any non-empty result must be treated
as speculative. The SYSTEM_CONTEXT (0x0050) decoder implements the full spec
§6.2 Table 20 layout (BootTime, TargetCount, TableBitmap, AcqUser, Hostname,
Domain, OSDetail, CaseRef). Two memdiver-local deviation fields (`uptime_ns`,
`os_version`) are appended at the payload tail for clock-skew insurance and
short OS label retention; pure-spec readers stop at block_header.length
after CaseRef and ignore the deviation tail.

All decoders here wrap the layout logic in try/except and fall back to
MslGenericBlock on any failure. This is the correct strategy for guessed
layouts, because the alternative (hard failure) would reject any conformant
real-world data that uses a future layout we haven't seen yet.
"""

import logging
import struct
from dataclasses import dataclass
from typing import List, Optional

from .enums import BlockType, POINTER_GRAPH_INTEGRITY_FLAG
from .hashing import HashAlgoUnavailable, hash_bytes
from .types import (MslBlockHeader, MslGenericBlock, MslParseError,
                    MslPointerGraph, MslPointerGraphEdge, MslPointerGraphNode,
                    MslThreadContext, MslThreadRegister)

logger = logging.getLogger("memdiver.msl.decoders_ext")


def _pad8(n: int) -> int:
    return (n + 7) & ~7


def _read_padded_str(buf: bytes, offset: int, length: int) -> str:
    if length <= 0:
        return ""
    return buf[offset:offset + length].split(b"\x00", 1)[0].decode("utf-8", errors="replace")

# -- Extended dataclasses --
# (MslThreadContext / MslThreadRegister live in types.py: spec-defined.)

@dataclass(frozen=True)
class MslFileDescriptor:
    block_header: MslBlockHeader
    fd: int
    path: str


@dataclass(frozen=True)
class MslNetworkConnection:
    block_header: MslBlockHeader
    local_port: int
    remote_port: int
    protocol: int
    addresses: bytes  # raw addr data


@dataclass(frozen=True)
class MslEnvironmentBlock:
    block_header: MslBlockHeader
    entries: dict  # key -> value


@dataclass(frozen=True)
class MslSecurityToken:
    block_header: MslBlockHeader
    token_type: int
    token_data: bytes


@dataclass(frozen=True)
class MslSystemContext:
    """SYSTEM_CONTEXT block (0x0050) — spec §6.2 Table 20 + memdiver deviation tail.

    Spec fields: boot_time_ns, target_count, table_bitmap, acq_user, hostname,
    domain, os_detail, case_ref.
    Local deviation fields (non-spec): uptime_ns, os_version.
    """
    block_header: MslBlockHeader
    # Spec Table 20 fields
    boot_time_ns: int
    target_count: int
    table_bitmap: int
    acq_user: str
    hostname: str
    domain: str
    os_detail: str
    case_ref: str
    # Local deviation tail (memdiver-specific, not in spec)
    uptime_ns: int
    os_version: str


# -- Decoders --

def decode_generic(
    hdr: MslBlockHeader, payload: bytes, byte_order: str,
) -> MslGenericBlock:
    """Capture raw payload as a generic block."""
    return MslGenericBlock(block_header=hdr, payload=bytes(payload))


# ThreadID(8) StartTime(8) Flags(2) ThreadState(1) Arch(1) RegCount(4)
# NameLen(2) Reserved(6) -- spec Table 19a; ThreadName (pad8) follows.
THREAD_CONTEXT_HEAD_SIZE = 0x20
# NameLen(1) Width(1) Flags(2) Reserved(4) -- spec Table 19b; Name (pad8)
# and Value (pad8) follow.
THREAD_REGISTER_HEAD_SIZE = 0x08


def decode_thread_context(
    hdr: MslBlockHeader, payload: bytes, byte_order: str,
) -> "MslThreadContext | MslGenericBlock":
    """Decode a Thread Context payload (type 0x0011, spec Tables 19a/19b).

    Falls back to :class:`MslGenericBlock` on a truncated or malformed
    payload (same contract as the other ext decoders), so one bad block
    never aborts ``collect_thread_contexts``.
    """
    try:
        return _decode_thread_context_strict(hdr, payload, byte_order)
    except (MslParseError, struct.error, IndexError, UnicodeDecodeError):
        return decode_generic(hdr, payload, byte_order)


def _decode_thread_context_strict(
    hdr: MslBlockHeader, payload: bytes, byte_order: str,
) -> MslThreadContext:
    bo = byte_order
    _require(payload, THREAD_CONTEXT_HEAD_SIZE, "THREAD_CONTEXT head")
    tid, start_ns, flags, state, arch, reg_count, name_len = struct.unpack_from(
        f"{bo}QQHBBIH", payload, 0)
    offset = THREAD_CONTEXT_HEAD_SIZE
    _require(payload, offset + name_len, "THREAD_CONTEXT name")
    name = _read_padded_str(payload, offset, name_len)
    offset += _pad8(name_len)
    registers = []
    for _ in range(reg_count):
        register, offset = _decode_thread_register(payload, offset, bo)
        registers.append(register)
    return MslThreadContext(
        block_header=hdr, thread_id=tid, start_time_ns=start_ns, flags=flags,
        state=state, arch=arch, name=name, registers=tuple(registers),
    )


def _decode_thread_register(payload: bytes, offset: int, bo: str):
    """Decode one Table 19b entry at *offset*; return ``(register, next)``."""
    _require(payload, offset + THREAD_REGISTER_HEAD_SIZE, "THREAD_CONTEXT register")
    name_len, width, flags = struct.unpack_from(f"{bo}BBH", payload, offset)
    offset += THREAD_REGISTER_HEAD_SIZE
    _require(payload, offset + name_len, "THREAD_CONTEXT register name")
    name = _read_padded_str(payload, offset, name_len)
    offset += _pad8(name_len)
    _require(payload, offset + width, "THREAD_CONTEXT register value")
    value = bytes(payload[offset:offset + width])
    offset += _pad8(width)
    return MslThreadRegister(name=name, width=width, flags=flags, value=value), offset


def _require(payload: bytes, end: int, ctx: str) -> None:
    if end > len(payload):
        raise MslParseError(f"{ctx} truncated: need {end} bytes, have {len(payload)}")


def decode_file_descriptor(
    hdr: MslBlockHeader, payload: bytes, byte_order: str,
) -> "MslFileDescriptor | MslGenericBlock":
    """Decode File Descriptor payload (type 0x0012)."""
    try:
        bo = byte_order
        fd = struct.unpack_from(f"{bo}I", payload, 0)[0]
        path_len = struct.unpack_from(f"{bo}H", payload, 4)[0]
        path = _read_padded_str(payload, 8, path_len)
        return MslFileDescriptor(block_header=hdr, fd=fd, path=path)
    except Exception:
        return decode_generic(hdr, payload, byte_order)


def decode_network_connection(
    hdr: MslBlockHeader, payload: bytes, byte_order: str,
) -> "MslNetworkConnection | MslGenericBlock":
    """Decode Network Connection payload (type 0x0013)."""
    try:
        bo = byte_order
        local_port = struct.unpack_from(f"{bo}H", payload, 0)[0]
        remote_port = struct.unpack_from(f"{bo}H", payload, 2)[0]
        protocol = struct.unpack_from(f"{bo}H", payload, 4)[0]
        addresses = bytes(payload[8:])
        return MslNetworkConnection(
            block_header=hdr, local_port=local_port,
            remote_port=remote_port, protocol=protocol,
            addresses=addresses,
        )
    except Exception:
        return decode_generic(hdr, payload, byte_order)


def decode_environment_block(
    hdr: MslBlockHeader, payload: bytes, byte_order: str,
) -> "MslEnvironmentBlock | MslGenericBlock":
    """Decode Environment Block payload (type 0x0014)."""
    try:
        bo = byte_order
        count = struct.unpack_from(f"{bo}I", payload, 0)[0]
        entries: dict = {}
        offset = 4
        for _ in range(count):
            key_len = struct.unpack_from(f"{bo}H", payload, offset)[0]
            offset += 2
            val_len = struct.unpack_from(f"{bo}H", payload, offset)[0]
            offset += 2
            key = _read_padded_str(payload, offset, key_len)
            offset += _pad8(key_len)
            val = _read_padded_str(payload, offset, val_len)
            offset += _pad8(val_len)
            entries[key] = val
        return MslEnvironmentBlock(block_header=hdr, entries=entries)
    except Exception:
        return decode_generic(hdr, payload, byte_order)


def decode_security_token(
    hdr: MslBlockHeader, payload: bytes, byte_order: str,
) -> "MslSecurityToken | MslGenericBlock":
    """Decode Security Token payload (type 0x0015)."""
    try:
        bo = byte_order
        token_type = struct.unpack_from(f"{bo}H", payload, 0)[0]
        token_data = bytes(payload[4:])
        return MslSecurityToken(
            block_header=hdr, token_type=token_type,
            token_data=token_data,
        )
    except Exception:
        return decode_generic(hdr, payload, byte_order)


def decode_system_context(
    hdr: MslBlockHeader, payload: bytes, byte_order: str,
) -> "MslSystemContext | MslGenericBlock":
    """Decode System Context payload (type 0x0050) per spec §6.2 Table 20.

    Parses the fixed 32-byte header, the variable-length spec tail (AcqUser /
    Hostname / optional Domain / OSDetail / optional CaseRef), then the
    memdiver-local deviation tail (uptime_ns + os_version). A pure-spec reader
    can ignore the deviation tail by stopping at block_header.block_length.
    """
    try:
        bo = byte_order
        (boot_time_ns, target_count, table_bitmap,
         acq_user_len, hostname_len, domain_len,
         os_detail_len, case_ref_len) = struct.unpack_from(
            f"{bo}QIIHHHHH", payload, 0,
        )
        offset = 0x20  # after 32-byte fixed header

        acq_user = _read_padded_str(payload, offset, acq_user_len)
        offset += _pad8(acq_user_len)

        hostname = _read_padded_str(payload, offset, hostname_len)
        offset += _pad8(hostname_len)

        if domain_len > 0:
            domain = _read_padded_str(payload, offset, domain_len)
            offset += _pad8(domain_len)
        else:
            domain = ""

        os_detail = _read_padded_str(payload, offset, os_detail_len)
        offset += _pad8(os_detail_len)

        if case_ref_len > 0:
            case_ref = _read_padded_str(payload, offset, case_ref_len)
            offset += _pad8(case_ref_len)
        else:
            case_ref = ""

        # Local deviation tail — optional; absent on pure-spec producers
        uptime_ns = 0
        os_version = ""
        if offset + 16 <= len(payload):
            uptime_ns, os_version_len = struct.unpack_from(
                f"{bo}QH6x", payload, offset,
            )
            offset += 16
            if os_version_len > 0 and offset + os_version_len <= len(payload):
                os_version = _read_padded_str(payload, offset, os_version_len)

        return MslSystemContext(
            block_header=hdr,
            boot_time_ns=boot_time_ns,
            target_count=target_count,
            table_bitmap=table_bitmap,
            acq_user=acq_user,
            hostname=hostname,
            domain=domain,
            os_detail=os_detail,
            case_ref=case_ref,
            uptime_ns=uptime_ns,
            os_version=os_version,
        )
    except Exception:
        return decode_generic(hdr, payload, byte_order)

# -- POINTER_GRAPH appendix decoder (0x1003) --


def decode_pointer_graph(
    hdr: MslBlockHeader, payload: bytes, byte_order: str,
) -> "MslPointerGraph | MslGenericBlock":
    """Decode a POINTER_GRAPH payload (type 0x1003, extension segment).

    Layout (see docs/file_formats/msl_v1_0_0.md):
      Header (16 bytes): node_count(u32), edge_count(u32), flags(u32),
                         reserved(u32)
      Nodes (variable): each is 12 bytes header + pad8(label_len) bytes
      Edges (variable): each is 12 bytes header + pad8(metadata_len) bytes
      Trailer (optional, 32 bytes): BLAKE3 of (header + nodes + edges)
        when (flags & POINTER_GRAPH_INTEGRITY_FLAG) is set
    """
    try:
        bo = byte_order
        node_count, edge_count, pg_flags = struct.unpack_from(
            f"{bo}III", payload, 0,
        )
        # +0x0C reserved u32 ignored
        offset = 0x10

        nodes: List[MslPointerGraphNode] = []
        for idx in range(node_count):
            if offset + 0x0C > len(payload):
                raise ValueError(f"truncated node {idx}")
            node_kind = payload[offset]
            # +0x01 reserved u8
            label_len = struct.unpack_from(f"{bo}H", payload, offset + 0x02)[0]
            value = struct.unpack_from(f"{bo}Q", payload, offset + 0x04)[0]
            label_off = offset + 0x0C
            label_adv = _pad8(label_len) if label_len > 0 else 0
            if label_off + label_adv > len(payload):
                raise ValueError(f"truncated node {idx} label")
            label = _read_padded_str(payload, label_off, label_len)
            nodes.append(MslPointerGraphNode(
                node_kind=node_kind, value=value, label=label,
            ))
            offset = label_off + label_adv

        edges: List[MslPointerGraphEdge] = []
        for idx in range(edge_count):
            if offset + 0x0C > len(payload):
                raise ValueError(f"truncated edge {idx}")
            src_idx, dst_idx = struct.unpack_from(f"{bo}II", payload, offset)
            edge_kind = payload[offset + 0x08]
            # +0x09 reserved u8
            metadata_len = struct.unpack_from(
                f"{bo}H", payload, offset + 0x0A,
            )[0]
            meta_off = offset + 0x0C
            meta_adv = _pad8(metadata_len) if metadata_len > 0 else 0
            if meta_off + meta_adv > len(payload):
                raise ValueError(f"truncated edge {idx} metadata")
            metadata = _read_padded_str(payload, meta_off, metadata_len)
            edges.append(MslPointerGraphEdge(
                src_idx=src_idx, dst_idx=dst_idx,
                edge_kind=edge_kind, metadata=metadata,
            ))
            offset = meta_off + meta_adv

        appendix_hash = None
        if pg_flags & POINTER_GRAPH_INTEGRITY_FLAG:
            if offset + 32 > len(payload):
                raise ValueError("truncated appendix integrity trailer")
            appendix_hash = bytes(payload[offset:offset + 32])
            # Spec: trailer is BLAKE3 over header + nodes + edges (everything
            # before the trailer). Bubble the stored hash up; let the caller
            # decide whether to verify it.

        return MslPointerGraph(
            block_header=hdr,
            nodes=tuple(nodes),
            edges=tuple(edges),
            appendix_hash=appendix_hash,
        )
    except Exception as exc:
        logger.warning("Falling back to generic for POINTER_GRAPH: %s", exc)
        return decode_generic(hdr, payload, byte_order)


def verify_pointer_graph_integrity(graph: "MslPointerGraph",
                                   raw_payload: bytes) -> Optional[bool]:
    """Verify a POINTER_GRAPH block's self-integrity trailer.

    Returns True when:
      - the block did not carry a trailer (no claim to verify), OR
      - the stored BLAKE3 matches a fresh hash of (header + nodes + edges).
    Returns False only when a trailer was present and the hash doesn't
    match. Returns None (unverifiable, not a mismatch) when the trailer
    cannot be recomputed because the ``blake3`` package is missing.
    Caller supplies the raw on-disk payload (not the decoded
    dataclass) so the verifier can recompute over the exact same bytes
    the producer hashed.
    """
    if graph.appendix_hash is None:
        return True
    if len(raw_payload) < 32:
        return False
    try:
        return hash_bytes(raw_payload[:-32]) == graph.appendix_hash
    except HashAlgoUnavailable as exc:
        logger.warning("POINTER_GRAPH trailer unverifiable: %s", exc)
        return None


# -- Collection helper --

def collect_generic_blocks(
    reader: object, block_type: int,
) -> List[MslGenericBlock]:
    """Collect blocks of any type as generic containers."""
    bo = reader._byte_order  # type: ignore[attr-defined]
    return [
        decode_generic(h, p, bo)
        for h, p in reader.iter_blocks()
        if h.block_type == block_type
    ]
