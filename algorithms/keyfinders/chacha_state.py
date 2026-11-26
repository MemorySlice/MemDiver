"""Find candidate keys in captured ChaCha20 cipher states.

Recognize the supported sigma-led and OpenSSL provider layouts.
Confirm a candidate when it reproduces the captured keystream block.
Report supported structural matches without a proof as unverified.
The finder skips known test vectors.
"""

from typing import Any, Dict, List, Optional, Sequence

from memdiver.algorithms.base import AlgorithmResult, AnalysisContext, BaseAlgorithm, Match
from memdiver.algorithms.keyfinders.proof import PROVEN, proof_metadata
from memdiver.core.constants import UNKNOWN_KEY
from memdiver.vol3plugins.linux.secrets import chacha, chacha_state_proof
from memdiver.vol3plugins.linux.secrets import keyscan as scanner

LABEL = "chacha20_state"
#: Bytes of state the hit covers: a libtomcrypt/sigma window, an OpenSSL provider context.
_SPAN = {"chacha-sigma": 144, "chacha-openssl-prov": 112}
#: Where the key sits inside that span.
_KEY_AT = {"chacha-sigma": 16, "chacha-openssl-prov": 0}
CONFIDENCE = {True: 1.0, False: 0.5}


def _match(data: Any, hit: Dict[str, Any]) -> Optional[Match]:
    family = hit["family"]
    key_offset = hit["va"]
    start = key_offset - _KEY_AT[family]
    if start < 0:
        return None
    proven = hit["proof"] == PROVEN
    length = min(_SPAN[family], len(data) - start)
    metadata: Dict[str, Any] = {
        "key_hex": hit["key"].hex(), "key_bits": hit["bits"], "key_offset": key_offset,
        "family": family, "layout": hit["layout"], "copies": len(hit["copies"]),
        **proof_metadata(proven)}
    return Match(offset=start, length=length, confidence=CONFIDENCE[proven], label=LABEL,
                 data=bytes(data[start:start + length]), metadata=metadata)


def find_chacha_states(data: Any) -> List[Match]:
    """Return supported ChaCha20 state matches in byte-offset order."""
    hits, _stats = scanner.scan([(0, bytes(data))], chacha=chacha,
                                chacha_proof=chacha_state_proof)
    matches = [_match(data, h) for h in hits if not h["test_vector"]]
    return sorted((m for m in matches if m is not None), key=lambda m: m.offset)


class ChachaStateAlgorithm(BaseAlgorithm):
    """Find ChaCha20 keys by their cached key-stream block / cipher-state structure."""

    name = "chacha_state"
    description = "ChaCha20 key finder (cipher state proves the key)"
    mode = UNKNOWN_KEY

    def run(self, dump_data: bytes, context: AnalysisContext) -> AlgorithmResult:
        matches = find_chacha_states(dump_data)
        proven = sum(1 for m in matches if m.metadata["proof"] == PROVEN)
        return AlgorithmResult(algorithm_name=self.name,
                               confidence=max((m.confidence for m in matches), default=0.0),
                               matches=matches,
                               metadata={"states": len(matches), "proven": proven})

    def estimate_working_set(self, size: int, context: Optional[AnalysisContext] = None,
                             sample: Optional[Sequence[bytes]] = None) -> int:
        """Budget additional space for the input buffer and scan intermediates."""
        return 2 * size + (64 << 20)
