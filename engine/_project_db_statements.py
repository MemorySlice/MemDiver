"""Pre-built INSERT / UPSERT statements of the project database.

Moved verbatim out of ``engine/project_db.py``; every name defined here
is re-exported from :mod:`memdiver.engine.project_db`, which stays the
import path callers use.
"""

from memdiver.engine._project_db_schema import _all_columns, _insert_sql

_INSERT_PROJECT = _insert_sql("projects", _all_columns("projects"))
_INSERT_DUMP = _insert_sql("dumps", _all_columns("dumps"))
_INSERT_RUN = _insert_sql("analysis_runs", _all_columns("analysis_runs"))
_INSERT_FINDING = _insert_sql("findings", _all_columns("findings"))
# The W5 proof ledger is DEDUPED, not appended blindly. `gt_id` used to be a
# uuid, which makes `ON CONFLICT` inert, and `persist_ground_truth_labels`
# now defaults to True — so re-running an analysis over the same dumps wrote a
# SECOND label for every already-proven key and inflated the truth denominator
# (and with it every recall figure computed against it). The key is now derived
# from the label's identity (:meth:`ProjectDB._ground_truth_identity`), so a
# re-run is a no-op instead of a duplicate.
#
# DO NOTHING, not DO UPDATE, unlike the two sweep ledgers: every column that is
# not part of the identity is an axis label rather than an observation that a
# later pass could legitimately CORRECT, so keeping the row already on disk
# loses nothing. `ground_truth` also has exactly one constraint (its PRIMARY
# KEY), so no conflict target is required.
_INSERT_GROUND_TRUTH = _insert_sql("ground_truth", _all_columns("ground_truth"),
                                   ignore_conflicts=True)
# Both ledger writers are re-run- and resume-safe: their primary keys are
# derived from the row's identity (:func:`_row_identity`), so re-inserting the
# same cell is an UPDATE of that one row rather than a second row.
#
# LAST WRITE WINS, deliberately, and it is NOT interchangeable with the
# ``DO NOTHING`` this used to be. ``DO NOTHING`` keeps the row already on disk,
# which is only equivalent when the re-submitted row is BYTE-IDENTICAL — and a
# resume cannot guarantee that. A first pass that recorded `present = FALSE`
# (a dump it could not fully read, a stride that missed the needle) and a
# second pass that finds the secret must end with the SECOND reading stored;
# under ``DO NOTHING`` the correction was accepted, counted in the return
# value, and thrown away.

#: The OBSERVATION columns of ``survival``: everything that records WHAT WAS
#: SEEN. Everything else on the row names WHICH CELL was seen (the identity and
#: corpus axes) and is deliberately absent here, so an UPDATE can never move a
#: row to a different cell or restamp its ``created_at``.
_SURVIVAL_UPDATE_COLUMNS = (
    "present", "first_offset", "hit_count", "method", "status",
    "format_name", "size_for_view",
)

#: The OBSERVATION columns of ``expected_secrets``: what the keylog said. The
#: corpus-run axes that compose ``expected_id`` stay fixed.
_EXPECTED_UPDATE_COLUMNS = (
    "identifier_hex", "secret_len", "keylog_path", "dumps_in_run",
    "keylog_status",
)

# `expected_secrets` has exactly one constraint (its PRIMARY KEY), so DuckDB
# accepts an untargeted DO UPDATE.
_INSERT_EXPECTED = _insert_sql("expected_secrets", _all_columns("expected_secrets"),
                               update_columns=_EXPECTED_UPDATE_COLUMNS)
# `survival` has TWO (the PK and `survival_cell_unique`), so the arbiter must be
# named. The cell index is the right one: it subsumes the PK direction whenever
# the unit key and the dump path agree, and it is the ONLY one that catches the
# other direction — two different `unit_key`s resolving to the same dump.
_INSERT_SURVIVAL = _insert_sql(
    "survival", _all_columns("survival"),
    conflict_target=("sweep_id", "dump_path", "secret_type"),
    update_columns=_SURVIVAL_UPDATE_COLUMNS)
# Degraded fallback for a database whose `survival_cell_unique` index could not
# be built (see :meth:`ProjectDB._ensure_indexes`). Naming a non-existent index
# as the arbiter is a BIND ERROR, so without this branch every survival write
# on such a database would fail outright — locking the owner out of their own
# project file, which is exactly what `_ensure_indexes` swallows the error to
# avoid. The PK still dedupes the same-unit-key direction; `degraded_indexes()`
# is how a sweep driver learns the other direction is unguarded.
_INSERT_SURVIVAL_PK_ONLY = _insert_sql(
    "survival", _all_columns("survival"),
    conflict_target=("survival_id",),
    update_columns=_SURVIVAL_UPDATE_COLUMNS)
_INSERT_SCHEMA_META = _insert_sql("schema_meta", ("key", "value"))

# -- sweep control plane: the MUTABLE tables ------------------------------
#
# These upserts are the documented exception to this module's append-only rule.
# A sweep row is re-declared on every resume and a unit row moves
# pending -> running -> done/failed IN PLACE; that in-place move is the entire
# point of a resume watermark, and appending a second row per transition would
# make "how far did this sweep get" a max() over history instead of a lookup.

#: Re-declaring a sweep refreshes its plan and its status, never its
#: ``created_at`` (when it was first planned) or its ``finished_at``
#: (:meth:`ProjectDB.finish_sweep` owns that).
_SWEEP_UPDATE_COLUMNS = (
    "corpus_id", "corpus_label", "config_digest", "max_units",
    "max_runs_per_library", "library_filter", "version_filter", "status",
    "units_planned", "started_at",
)

#: Starting a unit claims it: it owns the attempt counter, the input digest and
#: the start stamp, and CLEARS any ``finished_at`` left by a previous attempt.
#: It must not touch the watermark — a retry that crashes before writing one
#: would otherwise erase the previous attempt's.
_SWEEP_UNIT_START_UPDATE_COLUMNS = (
    "status", "inputs_digest", "digest_level", "attempt", "started_at",
    "finished_at",
)

#: Finishing a unit records the terminal status and the watermark, and leaves
#: ``started_at`` / ``attempt`` alone so the duration and the retry count of the
#: attempt that finished stay readable.
_SWEEP_UNIT_DONE_UPDATE_COLUMNS = (
    "status", "result_offset", "result_bytes", "finished_at",
)

# `sweeps` has one constraint (its PK), so no arbiter is needed.
_UPSERT_SWEEP = _insert_sql("sweeps", _all_columns("sweeps"),
                            update_columns=_SWEEP_UPDATE_COLUMNS)
# `sweep_units` has two (PK + `sweep_units_unit_unique`), so the arbiter must be
# named — and it is the natural key, since the PK is derived from it.
_UPSERT_SWEEP_UNIT_START = _insert_sql(
    "sweep_units", _all_columns("sweep_units"),
    conflict_target=("sweep_id", "unit_key"),
    update_columns=_SWEEP_UNIT_START_UPDATE_COLUMNS)
_UPSERT_SWEEP_UNIT_DONE = _insert_sql(
    "sweep_units", _all_columns("sweep_units"),
    conflict_target=("sweep_id", "unit_key"),
    update_columns=_SWEEP_UNIT_DONE_UPDATE_COLUMNS)

# -- v4: the differential ledger ------------------------------------------
#
# Both writers follow the `survival` pattern rather than `ground_truth`'s: the
# key is DERIVED from the row's identity and a re-submit UPDATES the
# observation columns. `DO NOTHING` would keep the stale row, and re-running a
# comparison is exactly how a result gets CORRECTED here — a second pass with a
# fixed alignment, or A3's ranking applied to a batch first written unranked,
# must end with the second reading stored.

#: The OBSERVATION columns of ``consensus_runs``: everything a re-run of the
#: same comparison is allowed to correct. The identity columns (``project_id``,
#: ``dump_paths``, ``alignment_method`` and the three boundaries) are absent by
#: construction — they compose ``consensus_id``, so an update could never move
#: the row anyway, and listing them would only make that look accidental.
#: ``created_at`` is absent so a re-run does not restamp when the comparison
#: was first recorded. ``run_id`` IS updatable: it names the most recent
#: ``analysis_runs`` row to produce this comparison, which is a fact about the
#: run and not about the comparison's identity.
_CONSENSUS_RUN_UPDATE_COLUMNS = (
    "run_id", "n_dumps", "bytes_compared", "bytes_discarded",
    "sizes_differed", "alignment_warnings",
    "invariant_bytes", "structural_bytes", "pointer_bytes",
    "key_candidate_bytes",
)

#: The OBSERVATION columns of ``candidate_regions``. ``consensus_id`` /
#: ``offset`` / ``length`` are the identity; everything else is a measurement
#: or a score, and item A3 re-writing a batch with real scores must land.
_CANDIDATE_UPDATE_COLUMNS = (
    "byte_class", "mean_variance", "mean_entropy", "rank", "score",
    "score_class_weight", "score_variance_component",
    "score_entropy_component", "score_length_component",
)

# `consensus_runs` has exactly ONE constraint (its PRIMARY KEY), so DuckDB
# accepts an untargeted DO UPDATE and no second unique index is declared. A
# natural-key index over (project_id, dump_paths, alignment_method, thresholds)
# would be a SECOND spelling of the same uniqueness the derived PK already
# enforces — and it would force every write to name an arbiter for no gain.
_INSERT_CONSENSUS_RUN = _insert_sql(
    "consensus_runs", _all_columns("consensus_runs"),
    update_columns=_CONSENSUS_RUN_UPDATE_COLUMNS)

# `candidate_regions` has TWO (the PK and `candidate_region_unique`), so the
# arbiter must be named — DuckDB refuses an untargeted DO UPDATE otherwise.
_INSERT_CANDIDATE = _insert_sql(
    "candidate_regions", _all_columns("candidate_regions"),
    conflict_target=("consensus_id", "offset", "length"),
    update_columns=_CANDIDATE_UPDATE_COLUMNS)
# Degraded fallback, exactly as `_INSERT_SURVIVAL_PK_ONLY` is: naming an index
# that does not exist is a BIND ERROR, so on a database where
# `_ensure_indexes` could not build `candidate_region_unique` every candidate
# write would fail outright and lock the owner out of their own project file.
# The derived PK covers the same key, so nothing is actually unguarded here.
_INSERT_CANDIDATE_PK_ONLY = _insert_sql(
    "candidate_regions", _all_columns("candidate_regions"),
    conflict_target=("candidate_id",),
    update_columns=_CANDIDATE_UPDATE_COLUMNS)
