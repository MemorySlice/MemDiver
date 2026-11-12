"""Re-chain a plaintext ``.msl`` under another integrity HashAlgo, changing nothing else.

The committed samples were first written with a BLAKE3 chain, which a bare ``pip install
volatility3`` cannot check (BLAKE3 is not in the standard library). The spec's HashAlgo
(Table 12) also allows SHA-256 and SHA-512/256, which the slim reader in ``vol3plugins/``
verifies stdlib-only. This script rewrites, in place and length-preserving, exactly the
integrity fields of a file (spec 4.4-4.6):

* the header's HashAlgo byte (0x3D),
* every block's PrevHash (block 0 chains from the header),
* the End-of-Capture FileHash and every End-of-Extension SegmentHash.

Every other byte (block UUIDs, timestamps, payloads, memory) is copied as is. The input chain
is verified first with MemDiver (refusing a broken file: re-chaining would launder tampering),
and the output is verified with both MemDiver and the stdlib slim reader. Encrypted
containers and files with a non-zero Module Entry DiskHash (a hash of an on-disk binary that
is not here to re-hash) are refused. Run from the repository root::

    python samples/rechain_msl.py --algo sha256 samples/ssh_libssh_client.msl ...

``build_samples.py`` and the wireguard-go build scripts write SHA-256 natively; this script
converted the samples that already existed (and the SSH slices, which have no build script:
they are memslicer captures).
"""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

from memdiver.msl.enums import BLOCK_HEADER_SIZE, BLOCK_MAGIC, BlockType, HashAlgo, HeaderFlag
from memdiver.msl.hashing import integrity_hasher_factory

ALGOS = {"sha256": HashAlgo.SHA256, "sha512_256": HashAlgo.SHA512_256, "blake3": HashAlgo.BLAKE3}
_HASH_ALGO_AT = 0x3D
_PREV_HASH_AT = 0x30  # inside the 80-byte block header (spec Table 6)
_DISK_HASH_LEN = 32
_HASH_CHUNK = 16 << 20  # bounded hashing, like memdiver.msl.integrity


class RechainError(ValueError):
    """The file cannot be re-chained without changing more than its integrity fields."""


def _blocks(data: bytearray, header_size: int):
    """``(offset, block_type, length)`` of every block after the file header."""
    offset = header_size
    while offset < len(data):
        if data[offset:offset + 4] != BLOCK_MAGIC:
            raise RechainError(f"no block magic at 0x{offset:X}")
        block_type, _flags, length = struct.unpack_from("<HHI", data, offset + 4)
        if length < BLOCK_HEADER_SIZE or offset + length > len(data):
            raise RechainError(f"bad BlockLength at 0x{offset:X}")
        yield offset, block_type, length
        offset += length


def _require_rechainable(path: Path) -> None:
    from memdiver.msl.integrity import verify_chain
    from memdiver.msl.reader import MslReader

    with open(path, "rb") as handle:
        flags = struct.unpack_from("<I", handle.read(16), 12)[0]  # header Flags (spec Table 3)
    if flags & HeaderFlag.ENCRYPTED:
        raise RechainError(f"{path}: encrypted container (PrevHash is zero inside)")
    with MslReader(path) as reader:
        report = verify_chain(reader)
        if not report.valid:
            raise RechainError(f"{path}: input chain does not verify: {report.errors}")
        if any(any(m.disk_hash) for m in reader.collect_modules()):
            raise RechainError(f"{path}: non-zero DiskHash cannot be re-hashed")


def rechain_bytes(data: bytes, hash_algo: int) -> bytes:
    """``data`` with its integrity fields recomputed under ``hash_algo`` (same length)."""
    new = integrity_hasher_factory(hash_algo)
    out = bytearray(data)

    def digest(start: int, end: int) -> bytes:
        """Hash of ``out[start:end]`` in bounded chunks (no full-span copy)."""
        hasher = new()
        with memoryview(out) as view:
            for chunk_at in range(start, end, _HASH_CHUNK):
                hasher.update(view[chunk_at:min(chunk_at + _HASH_CHUNK, end)])
        return hasher.digest()

    header_size = out[9]
    out[_HASH_ALGO_AT] = int(hash_algo)
    prev = digest(0, header_size)
    segment_start = None  # set after End-of-Capture / End-of-Extension
    for offset, block_type, length in list(_blocks(out, header_size)):
        out[offset + _PREV_HASH_AT:offset + _PREV_HASH_AT + 32] = prev
        payload = offset + BLOCK_HEADER_SIZE
        if block_type == BlockType.END_OF_CAPTURE:
            out[payload:payload + 32] = digest(0, offset)
        elif block_type == BlockType.END_OF_EXTENSION:
            out[payload:payload + 32] = digest(segment_start or 0, offset)
        if block_type in (BlockType.END_OF_CAPTURE, BlockType.END_OF_EXTENSION):
            segment_start = offset + length
        prev = digest(offset, offset + length)
    return bytes(out)


def _verify_output(path: Path) -> None:
    from memdiver.msl.integrity import verify_chain
    from memdiver.msl.reader import MslReader
    from memdiver.vol3plugins import msl_slim

    with MslReader(path) as reader:
        report = verify_chain(reader)
    slim = msl_slim.MslSlimReader(str(path)).open()
    try:
        slim_report = msl_slim.verify_container(slim)
    finally:
        slim.close()
    if not (report.valid and slim_report.valid):
        raise RechainError(f"{path}: re-chained file does not verify: "
                           f"{report.errors} / {slim_report.errors}")


def rechain_file(src: Path, dst: Path, hash_algo: int) -> None:
    """Verify ``src``, write its re-chained copy to ``dst`` and verify that with both readers."""
    _require_rechainable(src)
    dst.write_bytes(rechain_bytes(src.read_bytes(), hash_algo))
    _verify_output(dst)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--algo", choices=sorted(ALGOS), default="sha256")
    parser.add_argument("paths", nargs="+", type=Path)
    args = parser.parse_args(argv)
    for path in args.paths:
        tmp = path.with_name(path.name + ".rechain.tmp")
        try:
            rechain_file(path, tmp, ALGOS[args.algo])
            tmp.replace(path)
        finally:
            tmp.unlink(missing_ok=True)
        print(f"{path}: HashAlgo {ALGOS[args.algo].name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
