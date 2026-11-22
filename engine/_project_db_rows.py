"""Row-building helpers (ids, stamps, hit rows) of the project database.

Moved verbatim out of ``engine/project_db.py``; every name defined here
is re-exported from :mod:`memdiver.engine.project_db`, which stays the
import path callers use.
"""

import datetime
import json
import uuid
from typing import Optional, Sequence

from memdiver.engine._project_db_vocab import METHOD_CONSENSUS_SEARCH
from memdiver.msl.hashing import hash_bytes

def _json_array(values: Optional[Sequence[object]]) -> str:
    """Render a sequence as a JSON array string (``'[]'`` when empty).

    JSON, not a separator join, for the same reason
    :meth:`ProjectDB._json_filter` uses it: the values stored this way are DUMP
    PATHS and free-text alignment warnings, either of which can contain any
    separator a join might pick, and a re-parse would then silently split one
    entry into two. A ``str`` is passed through verbatim so a caller holding
    pre-rendered JSON is not double-encoded.
    """
    if values is None:
        return "[]"
    if isinstance(values, str):
        return values
    return json.dumps([str(v) for v in values])


def _now_iso() -> str:
    """UTC ISO-8601 stamp — the format every ``*_at`` column on this schema holds."""
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _new_id() -> str:
    """Random 32-hex id, for rows whose key is NOT derived (see :func:`_row_identity`)."""
    return uuid.uuid4().hex


def _row_identity(*parts: str) -> str:
    """Deterministic 32-hex row id derived from the row's IDENTITY *parts*.

    Why the two ledger tables cannot use :data:`_new_id`
    ---------------------------------------------------
    A uuid primary key makes ``ON CONFLICT DO NOTHING`` inert, so re-running a
    sweep — or resuming one — writes a SECOND row for every cell and every
    denominator entry. The damage is invisible to the obvious check: the
    invariant ``runs_found <= runs_attempted <= runs_expected`` still holds with
    both sides doubled, so the published fractions look untouched while the
    counts behind them are inflated.

    blake3 (via :mod:`msl.hashing`, which the repo already depends on) rather
    than md5: this is a repo-wide convention, and a collision here silently
    OVERWRITES one row with another instead of merely colliding.

    The parts are LENGTH-PREFIXED, not ``"|"``-joined. A plain separator join
    is not injective as soon as a component can contain the separator — and
    these components are dump paths and library names, which certainly can:
    ``("a", "b|c", "t")`` and ``("a|b", "c", "t")`` hashed to the same id, so
    two genuinely different cells became one row. ``len:value`` cannot be
    re-parsed ambiguously whatever the values contain.

    Raises :class:`memdiver.msl.hashing.HashAlgoUnavailable` without the
    ``blake3`` package: a substitute digest would give the same cell a
    different id on another machine and break the ``ON CONFLICT`` dedup.
    """
    joined = "".join(str(len(p)) + ":" + p for p in parts)
    return hash_bytes(joined.encode("utf-8")).hex()[:32]


def _confirmed_by(hit: dict) -> Optional[str]:
    """Provenance label for a hit: the explicit one, else ``"verifier"`` if verified."""
    return hit.get("confirmed_by") or ("verifier" if hit.get("verified") else None)


def _finding_row_from_hit(hit: dict, *, method: str = METHOD_CONSENSUS_SEARCH,
                          kind: str = "secret") -> dict:
    """Build a ``findings``-table row dict from a serialized hit dict.

    Shared by :meth:`ProjectDB.persist_report` and
    ``pipeline.AnalysisPipeline._persist_report`` so both persistence paths
    carry ``value_hex`` plus confirmed-key metadata identically (rather than
    diverging on whether the key bytes and confirmation marker are kept).

    The ``metadata`` field records whether the hit is a confirmed ground-truth
    key: ``confirmed`` (bool from ``verified``), ``confirmed_by`` (explicit
    label, else ``"verifier"`` when verified), and ``cipher``. ``None`` values
    are dropped.

    Every label a :class:`engine.results.SecretHit` carries — ``secret_type``,
    ``library``, ``phase``, ``dump_path``, ``verified``, and the corpus run
    number it calls ``run_id`` — is forwarded to its own column as well.
    ``finding_type`` keeps the historical ``secret_type`` value verbatim so
    ``finding_counts`` and ``query_findings(finding_type=)`` are unaffected;
    ``secret_type`` is the properly-named duplicate.

    *method* defaults to :data:`METHOD_CONSENSUS_SEARCH` because both callers
    persist hits produced by :class:`engine.correlator.SearchCorrelator`; a hit
    dict carrying its own ``method`` overrides it.
    """
    metadata = {
        "confirmed": bool(hit.get("verified")),
        "confirmed_by": _confirmed_by(hit),
        "cipher": hit.get("cipher"),
    }
    metadata = {k: v for k, v in metadata.items() if v is not None}
    secret_type = hit.get("secret_type", "")
    return {
        "finding_type": secret_type,
        "offset": hit.get("offset"),
        "length": hit.get("length"),
        "value_hex": hit.get("value_hex"),
        "value_text": hit.get("value_text"),
        "confidence": hit.get("confidence", 1.0),
        "metadata": metadata,
        "secret_type": secret_type,
        "kind": hit.get("kind", kind),
        "method": hit.get("method", method),
        "dump_path": str(hit.get("dump_path", "") or ""),
        "phase": hit.get("phase", "") or "",
        "canonical_phase": hit.get("canonical_phase", "") or "",
        "library": hit.get("library", "") or "",
        "verified": hit.get("verified"),
        # `SecretHit.run_id` is an int CORPUS RUN NUMBER, not a foreign key to
        # `analysis_runs` — every serializer emitted it and every writer then
        # discarded it, because there was no column to put it in. It lands in
        # `findings.run_number`, whose name matches its meaning and the four
        # other tables that carry the same axis.
        "run_number": int(hit.get("run_id") or 0),
    }
