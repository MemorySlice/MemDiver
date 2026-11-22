"""Closed vocabularies and input guards of the project database.

Moved verbatim out of ``engine/project_db.py``; every name defined here
is re-exported from :mod:`memdiver.engine.project_db`, which stays the
import path callers use.
"""

from typing import Tuple

from memdiver.core.service_errors import CapabilityError, ErrorCategory
from memdiver.core.variance import ByteClass

# -- method vocabulary ----------------------------------------------------
#
# ``findings.method``, ``ground_truth.method`` and ``survival.method`` all draw
# from this CLOSED set. It exists so a reader can tell a cheap corpus-wide
# observation apart from an expensive cryptographically-confirmed one without
# string-sniffing, and so precision/recall is never computed over rows that
# were never actually proven.

#: Keylog-truth substring scan: the secret bytes from ``keylog.csv`` were
#: searched for verbatim in the dump. Cheap, corpus-wide, NOT a cryptographic
#: proof. This is what the survival matrix is built from.
METHOD_KEYLOG_SUBSTRING = "keylog_substring"

#: :class:`engine.correlator.SearchCorrelator` running inside
#: :class:`engine.pipeline.AnalysisPipeline` (consensus-aware exact match).
METHOD_CONSENSUS_SEARCH = "consensus_search"

#: Entropy/brute-force candidate search over unlabelled regions.
METHOD_BRUTE_FORCE = "brute_force"

#: An oracle confirmed the candidate actually decrypts real traffic
#: (AEAD verifier or pcap/tshark). Expensive; this is what precision/recall
#: is computed over.
METHOD_ORACLE = "oracle"

#: The closed vocabulary, in increasing order of evidential strength.
METHODS = (
    METHOD_KEYLOG_SUBSTRING,
    METHOD_CONSENSUS_SEARCH,
    METHOD_BRUTE_FORCE,
    METHOD_ORACLE,
)

#: HARD RULE: the corpus survival pass must never write
#: ``confirmed_by='pcap'`` or ``confirmed_by='oracle'``. It only ever proves
#: "these keylog bytes are/are not present in this dump" — it runs no
#: decryption, so labelling its rows as oracle-confirmed would inflate the
#: proof ledger with unproven claims. Those two labels belong exclusively to
#: :meth:`ProjectDB.record_ground_truth_run` and the pcap oracle path.
SURVIVAL_FORBIDDEN_CONFIRMED_BY = ("pcap", "oracle")

# -- survival status vocabulary -------------------------------------------
#
# ``survival.status`` says WHAT HAPPENED when the cell was attempted, which is
# strictly more than ``present`` can express. Without it a writer that could not
# read the dump had exactly two options, both wrong: claim ``present = FALSE``
# (a false absence) or write no row at all (indistinguishable from never having
# tried). A missing ``present`` used to land in the column as SQL NULL, and
# because BOTH ``WHERE present`` and ``WHERE NOT present`` exclude NULL such a
# row counted toward ``runs_attempted`` but toward neither found nor absent —
# a silent deflation of the numerator.

#: The dump was opened and searched. ``present`` MUST be non-NULL. This is the
#: ONLY status that counts toward ``runs_attempted``.
SURVIVAL_STATUS_SEARCHED = "searched"

#: WE OPENED THE RIGHT BYTES AND COULD NOT READ THEM: the dump was reached and
#: the byte stream a search would have covered was established, but reading it
#: failed (truncated file, a view exposing 0 bytes, locked encrypted source, an
#: I/O error mid-scan). ``present`` stays NULL and the row does NOT count as
#: attempted; it exists so the cell renders "no data with a reason" rather than
#: a false absence.
#:
#: An UNSUPPORTED SOURCE FORMAT is deliberately NOT this status, and writes no
#: row at all — it renders as "not attempted" (``—``). The distinction is the
#: strength of the claim: ``unreadable`` asserts we looked at the correct byte
#: stream and it would not yield, whereas a refused format means we never
#: established WHICH stream a search would have covered (a region view with
#: holes and a VAS projection are different streams from the raw container), so
#: "we looked and failed" is more than the evidence supports.
#: :data:`engine.survival_scan.SCAN_OUTCOME_UNSUPPORTED_FORMAT` is that
#: verdict, and it is the unit-level outcome — not a row status — that carries
#: it.
SURVIVAL_STATUS_UNREADABLE = "unreadable"

#: The attempt itself failed (the worker raised). WRITES NO ROW — an errored
#: attempt is not an observation, and recording one would let a crash masquerade
#: as evidence. Accepted as an input so a caller can hand the writer a whole
#: batch and let it drop the failures.
SURVIVAL_STATUS_ERROR = "error"

#: The closed status vocabulary accepted by :meth:`ProjectDB.add_survival_batch`.
SURVIVAL_STATUSES = (
    SURVIVAL_STATUS_SEARCHED,
    SURVIVAL_STATUS_UNREADABLE,
    SURVIVAL_STATUS_ERROR,
)


def _validate_choice(value: str, allowed: Tuple[str, ...], where: str,
                     code: str) -> str:
    """Return *value* if it is in the closed set *allowed*, else raise.

    The shared shape behind every closed-vocabulary guard in this module. Unlike
    :func:`_validate_method` there is NO exempt empty string here: a sweep row
    has a real state from the moment it is written, and ``''`` would be an
    extra, undocumented one.
    """
    if not isinstance(value, str) or value not in allowed:
        raise CapabilityError(
            "unknown " + where + " " + repr(value) + "; expected one of "
            + ", ".join(repr(v) for v in allowed),
            category=ErrorCategory.INVALID_INPUT,
            code=code,
        )
    return value


def _validate_method(method: str, *, allowed: Tuple[str, ...] = METHODS,
                     where: str = "method") -> str:
    """Return *method* if it is in *allowed* (or the EMPTY STRING), else raise.

    An EMPTY STRING method stays legal: it is the column default and means "the
    writer did not classify this row", which is what every pre-v3 row already
    holds. Anything else must come from the closed :data:`METHODS` vocabulary —
    the point of that vocabulary is that a reader can tell a cheap corpus-wide
    observation from a cryptographically-confirmed one without string-sniffing,
    and one typo'd writer is enough to make that untrue forever.

    ONLY ``""`` IS EXEMPT, not every falsy value. The test used to be
    ``if method and ...``, which waved through every other falsy object and let
    two out-of-vocabulary values reach the column:

    * ``method=0`` stored the STRING ``'0'`` — a non-empty method outside the
      vocabulary, so ``WHERE method = ''`` (unclassified) and
      ``WHERE method = 'oracle'`` (proven) both miss it;
    * ``method=None`` stored SQL NULL — excluded by BOTH ``WHERE method = ''``
      AND ``WHERE method <> 'oracle'``, i.e. exactly the NULL trap that
      :data:`SURVIVAL_STATUS_SEARCHED` was introduced to close one table over.

    A non-``str`` is therefore rejected outright rather than silently coerced.
    """
    if not isinstance(method, str):
        raise CapabilityError(
            "invalid " + where + " " + repr(method) + "; expected a string"
            " from " + ", ".join(repr(m) for m in allowed) + " (or '')",
            category=ErrorCategory.INVALID_INPUT,
            code="project_db.unknown_method",
        )
    if method == "":
        return method
    return _validate_choice(method, allowed, where,
                            "project_db.unknown_method")


# -- sweep control-plane vocabularies -------------------------------------
#
# ``sweeps.status`` and ``sweep_units.status`` were documented in the DDL
# comments and nowhere else, so nothing could validate them and every caller
# had to hand-roll the strings. They are closed sets for the same reason
# :data:`METHODS` is: a resume decides what to re-run by comparing against
# them, and one typo'd status makes a finished unit look pending forever.

#: A sweep is planned, then runs, then reaches exactly one terminal state.
SWEEP_STATUSES = ("pending", "running", "completed", "failed", "cancelled")

#: A unit is planned, then runs, then reaches exactly one terminal state.
#: ``skipped`` is terminal too: it means "deliberately not swept" (filtered
#: out, or already covered by a previous sweep), which is NOT the same as
#: ``done`` and must not be counted as coverage.
SWEEP_UNIT_STATUSES = ("pending", "running", "done", "failed", "skipped")

#: Both are validated by :func:`_validate_choice`, defined above with the rest
#: of the closed-vocabulary guards.


# -- v4: differential-analysis vocabularies -------------------------------
#
# ``consensus_runs.alignment_method`` records HOW the N byte streams were put
# into correspondence before they were compared. It is a closed set for the
# same reason :data:`METHODS` is: a variance figure produced by ASLR-aware
# module+offset alignment and one produced by the flat-offset fallback are NOT
# comparable, and a reader that cannot tell them apart will compare them
# anyway. The producer side of this (``AlignmentReport``) is item A1's.

# Imported, never re-spelled: ``core.region_align`` owns this vocabulary and
# the producer side validates against the same tuple, so the column and the
# ``AlignmentReport`` that fills it cannot drift apart.
from memdiver.core.region_align import (  # noqa: E402
    ALIGNMENT_FILE_OFFSET,
    ALIGNMENT_METHODS,
    ALIGNMENT_MODULE_OFFSET,
    ALIGNMENT_VIRTUAL_ADDRESS,
)

#: ``candidate_regions.byte_class`` — the lower-cased names of
#: :class:`core.variance.ByteClass`, DERIVED from the enum rather than
#: re-spelled. The enum is the single source of truth for the four-way
#: classification; a hand-written tuple here would be a second one, and the
#: day a fifth class is added the DB would silently reject it.
BYTE_CLASSES: Tuple[str, ...] = tuple(c.name.lower() for c in ByteClass)

#: Class-boundary defaults for :meth:`ProjectDB.add_consensus_run`, MIRRORING
#: today's ``core.variance`` module constants rather than importing them.
#: Deliberate, and the one duplication in this module: the ``DEFAULT`` clauses
#: in the ``consensus_runs`` DDL below must be SQL literals anyway, so the
#: values already exist twice; and item A2 moves the boundaries out of module
#: constants and into the config path, at which point an import here would
#: break. Every producer is expected to pass the boundaries it actually used —
#: these defaults exist so a caller that has not been updated writes today's
#: real values instead of zeroes.
_DEFAULT_INVARIANT_MAX = 0.0
_DEFAULT_STRUCTURAL_MAX = 200.0
_DEFAULT_POINTER_MAX = 3000.0


def _require_nonempty(value: str, *, where: str, code: str, why: str) -> str:
    """Return *value* when it is a non-empty ``str``, else raise.

    Shared by the two ledger writers' ``sweep_id`` / ``dump_path`` guards, both
    of which fail SILENTLY rather than loudly when the field is empty — the row
    still writes, it just merges with somebody else's.
    """
    if not isinstance(value, str) or value == "":
        raise CapabilityError(
            where + " must be a non-empty string (got " + repr(value) + "). "
            + why,
            category=ErrorCategory.INVALID_INPUT,
            code=code,
        )
    return value
