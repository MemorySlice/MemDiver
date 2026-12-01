"""Decide when a pipeline run escalates, and fold the escalation's keys into its hits.

Trigger: brute force verified no key, or (with ``expected_keys``, a MINIMUM:
"at least N keys") fewer DISTINCT keys than that. Copies of one key at several
offsets count once, and so does a stored copy of a key in another encoding
(a word-swapped AES key, ``engine.key_identity``): rows are counted by
identity, never by raw bytes.

Once it runs, the escalation sweeps the whole floor-free candidate set and
keeps EVERY distinct key it verifies, not just the missing count: a TLS 1.3
session holds at least two secrets but often five or more. When some keys
were already found, only ADDITIONAL keys are collected (the known key bytes
are skipped). Its verified hits are merged
into a new ``escalate/hits.json`` (the brute-force artifact stays as it was),
sorted by offset like brute force sorts its own, so the emit stage and every
surface read one final hit set. Each merged hit carries ``source="escalate"``
plus its own ``verdict`` / ``hit_tier``: ``FLOOR_WAS_TOO_HIGH`` names a key the
brute-force floor (``brute_force_floor``) would have missed.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Set, Tuple

from memdiver.app.pipeline.run_verdict import ESCALATED_HIT_SOURCE, distinct_keys
from memdiver.engine.key_identity import key_identities, key_identity_hex, link_copies

logger = logging.getLogger(__name__)

#: Relative path of the merged (final) hit set inside a run's artifact dir.
MERGED_HITS_RELPATH = "escalate/hits.json"
#: Relative path of brute force's own hit set (left untouched by escalation).
BRUTE_FORCE_HITS_RELPATH = "brute_force/hits.json"


def final_hits_path(run_dir: Path) -> Path:
    """The run's FINAL hit set: ``escalate/hits.json`` when present, else brute force's.

    Every consumer of a run's hits (signature preview, refine, ...) reads this,
    so a key only the escalation found is a known finding everywhere. The
    returned brute-force path may not exist (a run that never verified).
    """
    merged = Path(run_dir) / MERGED_HITS_RELPATH
    return merged if merged.is_file() else Path(run_dir) / BRUTE_FORCE_HITS_RELPATH


def read_hits(hits_path: Optional[Path]) -> Optional[Dict[str, Any]]:
    """The ``hits.json`` document, or ``None`` when it cannot be read."""
    if hits_path is None:
        return None
    try:
        return json.loads(Path(hits_path).read_text())
    except (OSError, ValueError):
        return None


def refresh_neighborhoods(hits: List[Dict[str, Any]], state_path: Optional[Path],
                          neighborhood_pad: int) -> None:
    """Give escalation hits the neighborhood variance brute force gives its own hits.

    Brute force slices ``m2 / N`` from the consensus Welford state with its
    ``neighborhood_pad`` (``engine.brute_force._load_neighborhood_variance``);
    the escalation sweep sliced ``variance.npy`` with its own default pad.
    Re-slicing here through the SAME function makes merged rows uniform. A hit
    whose slice cannot be read keeps what it had.
    """
    from memdiver.engine.brute_force import _load_neighborhood_variance

    if state_path is None:
        return
    for hit in hits:
        try:
            start, variance = _load_neighborhood_variance(
                Path(state_path), int(hit["offset"]), int(hit["length"]),
                neighborhood_pad=neighborhood_pad)
        except (OSError, ValueError, KeyError) as exc:
            logger.warning("could not load neighborhood variance: %s", exc)
            continue
        hit["neighborhood_start"] = start
        hit["neighborhood_variance"] = variance


def escalation_needed(doc: Mapping[str, Any], expected_keys: Optional[int]) -> bool:
    """Zero verified hits, or fewer distinct keys than ``expected_keys``."""
    if int(doc.get("verified_count", 0)) == 0:
        return True
    return expected_keys is not None and distinct_keys(doc.get("hits") or []) < expected_keys


def known_keys_hex(doc: Mapping[str, Any]) -> List[str]:
    """The distinct key identities brute force already verified, in hit order."""
    return key_identities(doc.get("hits") or [])


def merge_new_hits(
    doc: Mapping[str, Any], candidates: Iterable[Mapping[str, Any]],
    as_row: Callable[[Mapping[str, Any]], Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Set[str]]:
    """``(merged, added, known)``: *doc*'s hits plus the NEW rows of *candidates*.

    A candidate is new when neither its place, its bytes nor its key identity
    (``engine.key_identity``) is already in *doc* or among the rows added
    before it; *as_row* turns it into a ``hits.json`` row. ``merged`` is sorted
    the way brute force sorts its own hits, with stored copies linked; with
    nothing added it is *doc*'s hits unchanged. ``known`` is *doc*'s key
    identities.
    """
    hits = [dict(h) for h in doc.get("hits") or []]
    taken = {(int(h["offset"]), int(h["length"])) for h in hits}
    known = set(key_identities(hits))
    seen_rows = {h.get("key_hex") for h in hits}
    added: List[Dict[str, Any]] = []
    for hit in candidates:
        place = (int(hit["offset"]), int(hit["length"]))
        if place in taken or hit["key_hex"] in seen_rows or key_identity_hex(hit) in known:
            continue
        taken.add(place)
        seen_rows.add(hit["key_hex"])
        added.append(as_row(hit))
    if not added:
        return hits, added, known
    merged = sorted(hits + added, key=lambda h: (int(h["offset"]),
                                                 int(h.get("region_index", 0)),
                                                 int(h["length"])))
    link_copies(merged)
    return merged, added, known


def merge_escalated_hits(doc: Mapping[str, Any], escalation: Mapping[str, Any],
                         out_path: Path, confirmed_by: str = "oracle") -> int:
    """Write brute-force hits + new escalation hits to ``out_path``; return how many were added.

    Nothing is written (and 0 returned) when the escalation added no new key.
    A row holding a stored copy of a key the escalation added in this merge
    (``engine.key_identity``) is kept beside it; a copy of a key brute force
    already had is not new.
    """
    merged, added, _known = merge_new_hits(
        doc, escalation.get("hits") or [],
        lambda hit: _as_brute_force_hit(hit, confirmed_by))
    if not added:
        return 0
    payload = {**doc, "hits": merged, "verified_count": len(merged),
               "brute_force_verified_count": len(merged) - len(added),
               "escalated_count": len(added)}
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    return len(added)


def _as_brute_force_hit(hit: Mapping[str, Any], confirmed_by: str) -> Dict[str, Any]:
    """An escalation hit in the brute-force ``hits.json`` row shape, plus provenance."""
    return {
        "offset": int(hit["offset"]), "length": int(hit["length"]),
        "key_hex": hit["key_hex"],
        # Not from a search-reduce region: the floor-free sweep found it.
        "region_index": -1,
        "neighborhood_start": int(hit.get("neighborhood_start", hit["offset"])),
        "neighborhood_variance": list(hit.get("neighborhood_variance") or []),
        "verified": True, "confirmed_by": confirmed_by,
        "source": ESCALATED_HIT_SOURCE,
        "verdict": hit.get("verdict"), "hit_tier": hit.get("hit_tier"),
        "phi_star": hit.get("phi_star"),
        **{k: hit[k] for k in _KEY_COPY_FIELDS if k in hit},
    }


#: The ``engine.key_identity`` marking an escalation hit carries into the merged set.
_KEY_COPY_FIELDS = ("encoding", "canonical_key_hex")
