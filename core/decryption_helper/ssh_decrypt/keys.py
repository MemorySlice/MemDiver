"""Session key material exported by ``memdiver.ssh.SSHKeys``."""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional, Set, Tuple

from .wire import AES_CTR_KEY_LENGTHS, CHACHA, DIRECTIONS


@dataclass
class KeyMaterial:
    """One direction's exported key bytes, merged over every process that holds them.

    The two endpoints of a connection hold the same key and MAC key; their IV fields
    can differ (an OpenSSH sshd exports its live CTR counter), so every distinct
    exported IV is kept as a candidate.
    """
    owners: List[Tuple[int, str]]
    direction: str
    cipher: str
    enc_key: bytes
    ivs: List[bytes] = field(default_factory=list)
    mac_key: Optional[bytes] = None
    matched: bool = False

    @property
    def pids(self) -> Set[int]:
        return {pid for pid, _ in self.owners}

    def merge(self, other: "KeyMaterial") -> None:
        """Take over the owners and IV candidates of another copy of these key bytes."""
        self.owners.extend(owner for owner in other.owners if owner not in self.owners)
        self.ivs.extend(iv for iv in other.ivs if iv not in self.ivs)

    def describe(self) -> str:
        owners = ", ".join("pid %d %s" % owner for owner in self.owners)
        ivs = {0: "", 1: ", IV"}.get(len(self.ivs), ", %d IVs" % len(self.ivs))
        return "%s [%s, %s, %d-byte key%s%s]" % (
            owners, self.direction, self.cipher, len(self.enc_key),
            ivs, ", MAC key" if self.mac_key else "")


def process_key_material(process: dict) -> Iterator[KeyMaterial]:
    """Group one process's rows into key sets: (key, IV candidates, MAC key) per direction."""
    owner = (int(process["pid"]), str(process.get("process", "?")))
    rows_by_direction: Dict[str, Dict[str, List[dict]]] = defaultdict(lambda: defaultdict(list))
    for row in process.get("rows", []):
        rows_by_direction[row.get("direction", "?")][row.get("kind", "")].append(row)
    for direction, rows in rows_by_direction.items():
        known_direction = direction in DIRECTIONS
        iv_rows = rows.get("iv", []) if known_direction else []
        mac_rows = rows.get("mac", []) if known_direction else []
        for row in rows.get("key", []):
            yield KeyMaterial([owner], direction, str(row.get("cipher", "?")), bytes.fromhex(row["key_hex"]),
                              paired_ivs(row, iv_rows), paired_mac_key(row, mac_rows))


def affinity(key_row: dict, row: dict) -> Tuple[bool, bool, bool]:
    """Sort key: the rows of the key row's own context, tier and cipher first."""
    return tuple(row.get(name) != key_row.get(name) for name in ("context", "tier", "cipher"))


def paired_rows(key_row: dict, rows: List[dict]) -> List[dict]:
    """``rows`` with the closest relatives of ``key_row`` first (stable otherwise)."""
    return sorted(rows, key=lambda row: affinity(key_row, row))


def paired_ivs(key_row: dict, iv_rows: List[dict]) -> List[bytes]:
    """Every distinct IV of the direction is a candidate; the key row's own IV first."""
    ivs: List[bytes] = []
    for row in paired_rows(key_row, iv_rows):
        iv = bytes.fromhex(row["key_hex"])
        if iv not in ivs:
            ivs.append(iv)
    return ivs


def paired_mac_key(key_row: dict, mac_rows: List[dict]) -> Optional[bytes]:
    """The MAC key closest to the key row (the first MAC row when none is closer)."""
    rows = paired_rows(key_row, mac_rows)
    return bytes.fromhex(rows[0]["key_hex"]) if rows else None


def load_key_material(path: str) -> List[KeyMaterial]:
    """Load the export; merge key sets with the same direction, key and MAC key.

    The cipher label is not part of the identity: the endpoints name the same
    key differently (``aes256-ctr`` vs ``aes256-ctr|cbc``); the key bytes decide.
    """
    with open(path, encoding="utf-8") as handle:
        processes = json.load(handle)
    merged: Dict[Tuple[str, bytes, Optional[bytes]], KeyMaterial] = {}
    for process in processes:
        for material in process_key_material(process):
            identity = (material.direction, material.enc_key, material.mac_key)
            if identity in merged:
                merged[identity].merge(material)
            else:
                merged[identity] = material
    return list(merged.values())


def fits_cipher(material: KeyMaterial, cipher: str) -> bool:
    if cipher == CHACHA:
        return material.cipher.startswith("chacha20") and len(material.enc_key) == 64
    if cipher in AES_CTR_KEY_LENGTHS:
        return (material.cipher.startswith("aes")
                and len(material.enc_key) == AES_CTR_KEY_LENGTHS[cipher])
    return False
