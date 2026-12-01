"""Find and prove each dump's own key for the proven plugin of a pipeline run.

A pipeline run verifies the REFERENCE dump's key (brute force with the run's oracle).
The other dumps of a differential run hold their own session keys, and the plugin
synthesizer needs one key per capture: a single key learnt from one capture cannot tell a
program constant beside it from another secret of the session
(``synth.vol3_plugin.high_entropy_context``).

So, per other dump ("peer"):

1. **Locate.** The anchor learnt around the reference key's copies
   (:func:`memdiver.architect.vol3_recipe.recipe_from_located_key`, the learner
   ``vol3 synthesize`` uses) is searched in the peer; the window at the key offset of every
   match is a candidate (at most :data:`MAX_PEER_CANDIDATES`). The high-entropy context
   rule is lifted for this anchor only because it LOCATES; it is never emitted.
2. **Prove.** A peer with its own oracle sample is proven by the run's format oracle with
   that sample (:data:`PROOF_FORMAT`); a peer without one by a memory-only derived-state
   chain over its own memory (:data:`PROOF_DERIVED`, hkdf-sha256 first: it names a master
   key). A low-entropy candidate is never taken. Exactly one distinct proven key makes the
   peer's key; none or several leave it without one (:data:`PROOF_NONE`, the reason in
   ``detail``).

Every :class:`DumpKey` names the proof its key got; key bytes never leave this module in a
report (``key_id`` is a sha256 prefix).

Memory is read zero-copy: each dump stays open while it is searched and its captured runs
are ``memoryview`` s over the reader (no per-run ``bytes`` copy); only a located key and
what an oracle reads are copied. Every dump opens with the run's key material, so an
encrypted capture's runs are its plaintext.
"""

from __future__ import annotations

import re
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple

#: The reference key: verified by the run's own brute force.
PROOF_BRUTE_FORCE = "brute_force"
#: A peer key proven by the run's format oracle with the peer's own sample.
PROOF_FORMAT = "format_oracle"
#: A peer key proven from the peer's memory alone (derived-state chain).
PROOF_DERIVED = "derived_state"
#: No key: nothing located, nothing proven, or several distinct keys proven.
PROOF_NONE = "none"
#: Memory-only chains tried on a peer without a sample, in this order.
DERIVED_CHAINS: Tuple[str, ...] = ("hkdf-sha256", "aes", "hmac-sha256")
#: Anchor matches taken per peer (the anchor of a real key matches its few copies).
MAX_PEER_CANDIDATES = 64

#: ``(va, data)`` per captured run; ``data`` is a ``memoryview`` while its dump is open.
Runs = List[Tuple[int, Any]]


@dataclass
class DumpKey:
    """One dump's key for the synthesis, and the proof it got."""

    index: int
    dump_path: str
    proof: str
    detail: str
    key: Optional[bytes] = field(default=None, repr=False)
    sample_path: Optional[str] = None
    chain: Optional[str] = None
    vas: List[int] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        from memdiver.engine.candidate_oracle import key_id
        return {"index": self.index, "dump_path": self.dump_path, "proof": self.proof,
                "detail": self.detail, "key_id": key_id(self.key) if self.key else None,
                "sample_path": self.sample_path, "chain": self.chain,
                "vas": [hex(v) for v in self.vas]}

    def to_live_dict(self) -> Dict[str, Any]:
        """:meth:`to_dict` plus ``key_hex``, for the LIVE run result only.

        The live result already carries key bytes (brute-force hits); the web UI
        prefills the export dialog with every dump's own key from it. The
        persisted task record drops ``key_hex`` (``run_summary.EMIT_KEY_FIELDS``).
        """
        return {**self.to_dict(), "key_hex": self.key.hex() if self.key else None}


def dump_keys(reference_key: bytes, dump_paths: Sequence[str], *, kind: str,
              params: Optional[Mapping[str, Any]], samples: Sequence[Optional[str]],
              is_cancelled: Optional[Callable[[], bool]] = None,
              key_material: Optional[Mapping[str, Any]] = None) -> List[DumpKey]:
    """The key of every dump (index 0 = the reference) and its proof; see the module doc.

    *key_material* (``open_dump`` keywords) opens every dump, so an encrypted run's
    captures are read decrypted.
    """
    reference = str(dump_paths[0])
    km = dict(key_material or {})
    with _open_runs(reference, km) as runs:
        vas = _find_all(runs, reference_key)
    keys = [DumpKey(0, reference, PROOF_BRUTE_FORCE, "verified by the run's brute force",
                    reference_key, _sample(samples, 0), vas=vas)]
    locate = _anchor(reference, reference_key, km)
    for index, path in enumerate(dump_paths[1:], start=1):
        if is_cancelled is not None and is_cancelled():
            from memdiver.engine.progress import Cancelled
            raise Cancelled()
        if isinstance(locate, str):
            keys.append(DumpKey(index, str(path), PROOF_NONE, locate))
            continue
        keys.append(_peer_key(index, str(path), locate, kind, params, _sample(samples, index),
                              km))
    return keys


def _sample(samples: Sequence[Optional[str]], index: int) -> Optional[str]:
    return samples[index] if index < len(samples) and samples[index] else None


# --------------------------------------------------------------------------- locate


@dataclass(frozen=True)
class _Locator:
    pattern: "re.Pattern[bytes]"
    key_offset: int
    key_length: int

    def candidates(self, runs: Runs) -> List[Tuple[int, bytes]]:
        found: List[Tuple[int, bytes]] = []
        for va, data in runs:
            for match in self.pattern.finditer(data):
                start = match.start() + self.key_offset
                key = bytes(data[start:start + self.key_length])
                if len(key) == self.key_length:
                    found.append((va + start, key))
                if len(found) >= MAX_PEER_CANDIDATES:
                    return found
        return found


def _anchor(reference: str, key: bytes,
            key_material: Optional[Mapping[str, Any]] = None) -> "_Locator | str":
    """The locator of the reference key's anchor, or why there is none."""
    from memdiver.architect.vol3_recipe import RecipeError, recipe_from_located_key
    try:
        recipe, _extras = recipe_from_located_key([reference], key.hex(), oracle_kind=None,
                                                  allow_high_entropy_context=True,
                                                  key_material=dict(key_material or {}) or None)
    except (RecipeError, ValueError) as exc:
        return "no anchor around the reference key to locate it with: %s" % exc
    anchor = next((loc for loc in recipe.locators if loc.kind == "anchor_regex"), None)
    if anchor is None:
        return "no anchor around the reference key to locate it with"
    tokens = str(anchor.params["pattern"]).split()
    regex = b"".join(b"." if t == "??" else re.escape(bytes.fromhex(t)) for t in tokens)
    return _Locator(re.compile(regex, re.DOTALL), int(recipe.decoder.key_offset),
                    int(recipe.decoder.key_length))


# --------------------------------------------------------------------------- prove


def _peer_key(index: int, path: str, locate: _Locator, kind: str,
              params: Optional[Mapping[str, Any]], sample: Optional[str],
              key_material: Optional[Mapping[str, Any]] = None) -> DumpKey:
    with _open_runs(path, key_material) as runs:
        return _prove_peer(index, path, runs, locate, kind, params, sample)


def _prove_peer(index: int, path: str, runs: Runs, locate: _Locator, kind: str,
                params: Optional[Mapping[str, Any]], sample: Optional[str]) -> DumpKey:
    """:func:`_peer_key` over *runs*, which are valid only while the peer is open."""
    from memdiver.engine.candidate_oracle import LOW_ENTROPY_BITS, entropy_bits
    from memdiver.engine.oracle_memory import oracle_context
    candidates = [(va, key) for va, key in locate.candidates(runs)
                  if entropy_bits(key) >= LOW_ENTROPY_BITS]
    if not candidates:
        return DumpKey(index, path, PROOF_NONE, "the reference key's anchor matches no "
                                                "high-entropy candidate here", None, sample)
    ctx = oracle_context(runs=runs)
    provers = _format_provers(kind, params, sample) if sample else _derived_provers()
    proven: Dict[bytes, Tuple[str, str, Optional[str]]] = {}
    for va, key in candidates:
        if key not in proven:
            outcome = _prove(provers, key, ctx, va)
            if outcome is not None:
                proven[key] = outcome
    return _verdict(index, path, sample, proven, candidates)


def _verdict(index: int, path: str, sample: Optional[str],
             proven: Dict[bytes, Tuple[str, str, Optional[str]]],
             candidates: Sequence[Tuple[int, bytes]]) -> DumpKey:
    if not proven:
        return DumpKey(index, path, PROOF_NONE, "%d located candidate(s), none proven by %s"
                       % (len({k for _v, k in candidates}),
                          "the format oracle and this dump's sample" if sample
                          else "a memory-only derived-state chain"), None, sample)
    if len(proven) > 1:
        return DumpKey(index, path, PROOF_NONE, "%d distinct keys proven at the anchor: "
                       "ambiguous" % len(proven), None, sample)
    (key, (proof, detail, chain)), = proven.items()
    return DumpKey(index, path, proof, detail, key, sample, chain,
                   [va for va, k in candidates if k == key])


Prover = Tuple[str, Optional[str], Any, str]   # (proof, chain, oracle, kind)


def _format_provers(kind: str, params: Optional[Mapping[str, Any]],
                    sample: str) -> List[Prover]:
    from memdiver.engine import candidate_oracle as co
    from memdiver.engine.resources.format_oracle import load_format_sample
    chain = co.Chain(kind, kind, dict(params or {}), load_format_sample(kind, sample))
    return [(PROOF_FORMAT, None, co.build_oracle(chain), kind)]


def _derived_provers() -> List[Prover]:
    from memdiver.engine import candidate_oracle as co
    return [(PROOF_DERIVED, name, co.build_oracle(co.derived_chain(name)), co.DERIVED_STATE)
            for name in DERIVED_CHAINS]


def _prove(provers: Sequence[Prover], key: bytes, ctx: Dict[str, Any],
           va: int) -> Optional[Tuple[str, str, Optional[str]]]:
    from memdiver.engine.candidate_oracle import verify_built
    for proof, chain, oracle, kind in provers:
        lengths = getattr(oracle, "candidate_lengths", None)
        if lengths and len(key) not in lengths:
            continue
        result = verify_built(oracle, kind, key, ctx, offset=va)
        if result.proven:
            return proof, "%s: %s" % (result.outcome, result.verdict.detail), chain
    return None


# --------------------------------------------------------------------------- memory


@contextmanager
def _open_runs(path: str, key_material: Optional[Mapping[str, Any]] = None) -> Iterator[Runs]:
    """*path*'s captured runs, zero-copy, valid only inside the ``with`` block.

    The views are released before the dump closes (an mmap refuses to close while a view
    is exported), so nothing taken from them may outlive the block uncopied.
    """
    from memdiver.core.dump_source import open_dump
    with open_dump(Path(path), **dict(key_material or {})) as source:
        runs = list(_range_views(source))
        try:
            yield runs
        finally:
            for _va, data in runs:
                if isinstance(data, memoryview):
                    data.release()


def _range_views(source: Any) -> Iterator[Tuple[int, Any]]:
    """``(va, data)`` per captured run of an open *source*: zero-copy views for a
    Memory Slice, ``iter_ranges`` data otherwise (see ``dump_source.iter_range_views``)."""
    from memdiver.core.dump_source import iter_range_views
    return iter_range_views(source)


def _find_all(runs: Runs, key: bytes, limit: int = 16) -> List[int]:
    """Up to *limit* addresses of *key* in *runs*, overlaps included (as
    ``oracle_memory.find_in_runs``), over ``bytes`` or ``memoryview`` data."""
    hits: List[int] = []
    if not key:
        return hits
    pattern = re.compile(b"(?=" + re.escape(key) + b")", re.DOTALL)
    for va, data in runs:
        for match in pattern.finditer(data):
            hits.append(va + match.start())
            if len(hits) >= limit:
                return hits
    return hits


__all__ = ["DERIVED_CHAINS", "DumpKey", "MAX_PEER_CANDIDATES", "PROOF_BRUTE_FORCE",
           "PROOF_DERIVED", "PROOF_FORMAT", "PROOF_NONE", "dump_keys"]
