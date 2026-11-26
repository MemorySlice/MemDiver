"""OpenSSH shielded private key finder: sshd host keys and ssh-agent keys, unshielded and proven.

A thin wrapper over the stdlib core ``vol3plugins/linux/secrets/openssh_shield.py`` (the engine
of the ``memdiver.ssh_hostkeys`` Volatility 3 plugin). OpenSSH >= 8.1 keeps long-lived private
keys AES-256-CTR-encrypted under the SHA-512 of a 16 KiB pre-key held in the same process; a
``struct sshkey`` ends with the members ``shielded_private`` / ``shielded_len`` /
``shield_prekey`` / ``shield_prekey_len`` (= 16384). A hit is ``proven`` when the unshielded
serialisation parses with its 1, 2, 3 ... padding AND its private part re-derives its public
key (Ed25519 seed, ECDSA ``d * G == Q``, RSA ``n == p * q`` / ``e * d`` / ``iqmp``); DSA,
XMSS, certificate and FIDO ``sk-`` keys are ``unverified``. Hits carry the public key and its
``SHA256:`` fingerprint, never private key bytes.

The members are virtual addresses, the finder sees a window of bytes. The window's base
address is found from the bytes themselves: the pre-key and the blob must lie in the window,
and only a page-aligned base whose pre-key decrypts the blob's first block into a key-type
name is accepted (a wrong base passes with probability ~2^-90); the first base that works is
tried first for the window's other structs. So the struct, its pre-key and its blob must be
in one window of a page-aligned, VA-contiguous run (every captured ``.msl`` run, a raw dump of
whole pages); a heap split by an uncaptured page is not searched across the gap.
"""

from typing import Any, Dict, Iterator, List, Optional, Sequence

from memdiver.algorithms.base import AlgorithmResult, AnalysisContext, BaseAlgorithm, Match
from memdiver.algorithms.keyfinders.proof import proof_metadata
from memdiver.core.constants import UNKNOWN_KEY
from memdiver.vol3plugins.linux.secrets import aes, ed25519, nist_ec
from memdiver.vol3plugins.linux.secrets import openssh_shield as shield

LABEL = "openssh_shielded_key"
PAGE = 4096
CONFIDENCE = {shield.PROVEN: 1.0, shield.UNVERIFIED: 0.5, shield.REJECTED: 0.25}


def _reader(data: bytes, base: int):
    """``read(va, length)`` over ``data`` mapped at ``base``; None outside it."""
    def read(va: int, length: int) -> Optional[bytes]:
        at = va - base
        return data[at:at + length] if 0 <= at and at + length <= len(data) else None
    return read


def _bases(size: int, candidate: Dict[str, Any], known: Sequence[int]) -> Iterator[int]:
    """Page-aligned bases that put the pre-key and the blob inside a ``size``-byte window."""
    prekey_va, blob_va = candidate["prekey_va"], candidate["shielded_va"]
    low = max(prekey_va - (size - shield.PREKEY_LEN), blob_va - (size - candidate["shielded_len"]), 0)
    high = min(prekey_va, blob_va)
    yield from (base for base in known if low <= base <= high)
    yield from range(-(-low // PAGE) * PAGE, high + 1, PAGE)


def _locate(data: bytes, candidate: Dict[str, Any], known: Sequence[int]) -> Optional[int]:
    """The window base under which the candidate's pre-key opens its blob, or None."""
    for base in _bases(len(data), candidate, known):
        prekey_at, blob_at = candidate["prekey_va"] - base, candidate["shielded_va"] - base
        prekey = data[prekey_at:prekey_at + shield.PREKEY_LEN]
        if not any(prekey[:64]):
            continue
        head = shield.unshield(aes, prekey, data[blob_at:blob_at + shield.BLOCK])
        if shield.leads_with_key_type(head):
            return base
    return None


def _match(data: bytes, candidate: Dict[str, Any], base: int, key: Dict[str, Any]) -> Match:
    offset = candidate["offset"]
    metadata: Dict[str, Any] = {
        "key_type": key["type"], "key_size": key["size"], "verdict": key["verdict"],
        "checks": shield.checks_text(key["checks"]), "fingerprint": key["fingerprint"],
        "public_key": shield.public_key_line(key["public_blob"]), "detail": key["detail"],
        "prekey_offset": candidate["prekey_va"] - base,
        "shielded_offset": candidate["shielded_va"] - base,
        "shielded_len": candidate["shielded_len"],
        **proof_metadata(key["verdict"] == shield.PROVEN)}
    return Match(offset=offset, length=shield.MEMBERS_LEN, confidence=CONFIDENCE[key["verdict"]],
                 label=LABEL, data=bytes(data[offset:offset + shield.MEMBERS_LEN]),
                 metadata=metadata)


def find_shielded_keys(data: Any) -> List[Match]:
    """Return recognized shielded key matches in offset order.

    Supply a page-aligned buffer that covers one continuous virtual range.
    A match includes a verdict for the recovered key.
    """
    data = bytes(data)
    matches: List[Match] = []
    known: List[int] = []
    for candidate in shield.candidates(data, 0):
        base = _locate(data, candidate, known)
        if base is None:
            continue
        if base not in known:
            known.insert(0, base)
        moved = dict(candidate, va=base + candidate["offset"])
        key = shield.examine(_reader(data, base), moved, aes, ed25519, nist_ec)
        if key is not None:
            matches.append(_match(data, candidate, base, key))
    return sorted(matches, key=lambda m: m.offset)


class OpensshShieldedKeyAlgorithm(BaseAlgorithm):
    """Find OpenSSH shielded private keys (struct sshkey) and prove them by re-derivation."""

    name = "openssh_shielded_key"
    description = "OpenSSH shielded private key finder (host / agent keys, proven by re-derivation)"
    mode = UNKNOWN_KEY

    def run(self, dump_data: bytes, context: AnalysisContext) -> AlgorithmResult:
        matches = find_shielded_keys(dump_data)
        proven = sum(1 for m in matches if m.metadata["verdict"] == shield.PROVEN)
        return AlgorithmResult(algorithm_name=self.name,
                               confidence=max((m.confidence for m in matches), default=0.0),
                               matches=matches,
                               metadata={"keys": len(matches), "proven": proven})

    def estimate_working_set(self, size: int, context: Optional[AnalysisContext] = None,
                             sample: Optional[Sequence[bytes]] = None) -> int:
        """Budget twice the input size plus 1 MiB for scan overhead."""
        return 2 * size + (1 << 20)
