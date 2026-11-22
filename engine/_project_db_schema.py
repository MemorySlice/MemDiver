"""Column definitions and generated DDL of the project database.

Moved verbatim out of ``engine/project_db.py``; every name defined here
is re-exported from :mod:`memdiver.engine.project_db`, which stays the
import path callers use.
"""

from typing import Dict, Optional, Tuple

#: Bump whenever :data:`_ADDED_COLUMNS` or :data:`_TABLE_COLUMNS` changes.
#: Stored in the ``schema_meta`` table so :meth:`ProjectDB.open` can tell a
#: v1 database (no ``schema_meta`` row at all) from an up-to-date one.
_SCHEMA_VERSION = 4

# -- schema ---------------------------------------------------------------
#
# Column definitions are the SINGLE source of truth for this schema: the
# ``CREATE TABLE`` statements, the ``ALTER TABLE ... ADD COLUMN`` migration and
# every ``INSERT`` column list are all generated from them below. That is
# deliberate — a hand-written CREATE plus a hand-written ALTER is exactly how a
# freshly-created database ends up with a different column ORDER than a
# migrated one.
#
# Only identifiers that come from these literal, frozen module-level tuples are
# ever interpolated into SQL text. No caller-supplied value reaches a statement
# string; every value is bound as a ``$n`` parameter.

#: The v1 (pre-migration) columns of each legacy table, in ``CREATE`` order.
_V1_COLUMNS: Dict[str, Tuple[Tuple[str, str], ...]] = {
    "projects": (
        ("project_id", "VARCHAR PRIMARY KEY"),
        ("name", "VARCHAR"),
        ("created_at", "VARCHAR"),
        ("description", "VARCHAR DEFAULT ''"),
    ),
    "dumps": (
        ("dump_id", "VARCHAR PRIMARY KEY"),
        ("project_id", "VARCHAR"),
        ("file_path", "VARCHAR"),
        ("file_type", "VARCHAR"),
        ("file_size", "BIGINT"),
        ("added_at", "VARCHAR"),
        ("metadata_json", "VARCHAR DEFAULT '{}'"),
    ),
    "analysis_runs": (
        ("run_id", "VARCHAR PRIMARY KEY"),
        ("project_id", "VARCHAR"),
        ("dump_id", "VARCHAR"),
        ("started_at", "VARCHAR"),
        ("finished_at", "VARCHAR"),
        ("status", "VARCHAR DEFAULT 'running'"),
        ("config_json", "VARCHAR DEFAULT '{}'"),
    ),
    "findings": (
        ("finding_id", "VARCHAR PRIMARY KEY"),
        ("run_id", "VARCHAR"),
        ("finding_type", "VARCHAR"),
        ("offset", "BIGINT"),
        ("length", "INTEGER"),
        ("value_hex", "VARCHAR"),
        ("value_text", "VARCHAR"),
        ("confidence", "DOUBLE DEFAULT 1.0"),
        ("metadata_json", "VARCHAR DEFAULT '{}'"),
        ("created_at", "VARCHAR"),
    ),
    "ground_truth": (
        ("gt_id", "VARCHAR PRIMARY KEY"),
        ("run_id", "VARCHAR"),
        ("offset", "BIGINT"),
        ("length", "INTEGER"),
        ("key_hex", "VARCHAR"),
        ("secret_type", "VARCHAR"),
        ("cipher", "VARCHAR"),
        ("confirmed_by", "VARCHAR"),
        ("library", "VARCHAR"),
        ("version", "VARCHAR"),
        ("created_at", "VARCHAR"),
    ),
}

#: Columns added by v2, appended to each legacy table in this exact order.
#: Frozen: the tuple order is part of the on-disk contract, because a migrated
#: database gets these appended by ``ALTER TABLE`` while a fresh one gets them
#: from ``CREATE TABLE`` — the two must agree.
#:
#: Every entry carries a ``DEFAULT`` (except ``findings.verified``, which is
#: deliberately three-valued) so the ``ALTER`` back-fills pre-existing rows
#: instead of leaving them NULL.
_ADDED_COLUMNS: Dict[str, Tuple[Tuple[str, str], ...]] = {
    "projects": (
        ("library", "VARCHAR DEFAULT ''"),
        ("protocol_version", "VARCHAR DEFAULT ''"),
        ("library_version", "VARCHAR DEFAULT 'unknown'"),
        ("version_axis", "VARCHAR DEFAULT 'protocol_version'"),
        ("scenario", "VARCHAR DEFAULT ''"),
        ("protocol", "VARCHAR DEFAULT ''"),
    ),
    "dumps": (
        ("phase", "VARCHAR DEFAULT ''"),
        ("canonical_phase", "VARCHAR DEFAULT ''"),
        ("run_number", "INTEGER DEFAULT 0"),
        ("library", "VARCHAR DEFAULT ''"),
        ("run_id", "VARCHAR DEFAULT ''"),
    ),
    "analysis_runs": (
        ("phase", "VARCHAR DEFAULT ''"),
        ("canonical_phase", "VARCHAR DEFAULT ''"),
        ("run_number", "INTEGER DEFAULT 0"),
        ("library", "VARCHAR DEFAULT ''"),
        ("protocol_version", "VARCHAR DEFAULT ''"),
        ("library_version", "VARCHAR DEFAULT 'unknown'"),
        ("scenario", "VARCHAR DEFAULT ''"),
        ("run_dir", "VARCHAR DEFAULT ''"),
        ("keylog_path", "VARCHAR DEFAULT ''"),
        ("pcap_path", "VARCHAR DEFAULT ''"),
    ),
    "findings": (
        ("secret_type", "VARCHAR DEFAULT ''"),
        # secret / string / crypto_key. Lets an aggregator filter on `kind`
        # instead of string-sniffing the free-form `finding_type` (which keeps
        # its historical value verbatim for `finding_counts` /
        # `query_findings(finding_type=)`).
        ("kind", "VARCHAR DEFAULT 'secret'"),
        ("method", "VARCHAR DEFAULT ''"),
        ("dump_path", "VARCHAR DEFAULT ''"),
        ("phase", "VARCHAR DEFAULT ''"),
        ("canonical_phase", "VARCHAR DEFAULT ''"),
        ("library", "VARCHAR DEFAULT ''"),
        # Three-valued on purpose: NULL = never verified, FALSE = verifier ran
        # and rejected, TRUE = verifier confirmed. A DEFAULT of FALSE would
        # turn "not checked" into "checked and wrong".
        ("verified", "BOOLEAN DEFAULT NULL"),
        # v3. `SecretHit.run_id` is the CORPUS RUN NUMBER (`engine/results.py`),
        # and every persistence path serialized it and then dropped it on the
        # floor — there was no column to put it in, so "which of the 2,600 runs
        # produced this finding" was unrecoverable from the DB. Named
        # `run_number` to match the identically-meaning column on `dumps`,
        # `analysis_runs`, `survival` and `expected_secrets`; the bare name
        # `run_id` is already taken here by the FK to `analysis_runs`.
        ("run_number", "INTEGER DEFAULT 0"),
    ),
    "ground_truth": (
        ("phase", "VARCHAR DEFAULT ''"),
        ("canonical_phase", "VARCHAR DEFAULT ''"),
        ("dump_id", "VARCHAR DEFAULT ''"),
        ("dump_path", "VARCHAR DEFAULT ''"),
        ("library_version", "VARCHAR DEFAULT 'unknown'"),
        ("scenario", "VARCHAR DEFAULT ''"),
        ("run_number", "INTEGER DEFAULT 0"),
        ("method", "VARCHAR DEFAULT ''"),
        # Duplicate of `key_hex`, deliberately. `persist_ground_truth` has
        # always written the secret BYTES into the column named `key_hex`, so
        # a consumer reading `key_hex` expecting a key IDENTIFIER gets the
        # secret material instead. Renaming would break `list_ground_truth`
        # consumers and the Phase-1 W5 ledger contract, so both columns are
        # written with the same value: `value_hex` is the correctly-named one,
        # `key_hex` is kept for compatibility.
        ("value_hex", "VARCHAR DEFAULT ''"),
    ),
    # -- v3 additions to the tables v2 introduced whole ---------------------
    #
    # These live here, not in `_V2_TABLES`, for exactly the reason the legacy
    # tables' additions do: `CREATE TABLE IF NOT EXISTS` is a NO-OP against a
    # database that already has the table, so a v2 database would never grow
    # them. Listing them here routes them through `_ensure_columns`' ALTER
    # probe while `_TABLE_COLUMNS` still appends them to the CREATE in the same
    # order, keeping a fresh and a migrated database identical.
    "expected_secrets": (
        # v3. Which sweep wrote the row. `resolve_project_db()` opens a single
        # global `default_db_path()`, so without this two corpora — or two
        # sweep configurations over one corpus — merge into one
        # indistinguishable pile of denominator rows.
        ("sweep_id", "VARCHAR DEFAULT ''"),
        # v3. 33 of the 2,600 corpus run directories contain ZERO `.dump`
        # files, and 31 of those have a complete `keylog.csv` and a non-empty
        # `traffic.pcap`. A denominator written by a per-dump worker loses all
        # of them, which makes `runs_expected == runs_attempted` true BY
        # CONSTRUCTION. Recording the dump count lets such a run render as
        # "no data" WITH A REASON instead of vanishing.
        ("dumps_in_run", "INTEGER DEFAULT 0"),
        # v3. The other half of that reason: '' = not recorded, 'ok' = parsed,
        # 'no_keylog' = the run has no keylog at all, 'unreadable' = there is
        # one but it did not parse. `core/keylog.py` swallows every exception
        # and returns [], which without this column is indistinguishable from a
        # genuinely empty keylog — i.e. from a true zero denominator.
        ("keylog_status", "VARCHAR DEFAULT ''"),
    ),
    "survival": (
        # v3. Same reason as on `expected_secrets`: one global DB file.
        ("sweep_id", "VARCHAR DEFAULT ''"),
        # v3. See :data:`SURVIVAL_STATUSES`. Defaulted to 'searched' so every
        # pre-v3 row — all of which WERE searched — keeps its meaning.
        ("status", "VARCHAR DEFAULT 'searched'"),
        # v3. `DumpSource.format_name` of the source actually opened. Every
        # corpus dump is ET_DYN and falls through to `RawDumpSource`; a future
        # mixed corpus resolving to a region view or a VAS projection would
        # search a DIFFERENT BYTE STREAM and report `✗` for format reasons.
        # Recording the format is what keeps that distinguishable from a real
        # absence.
        ("format_name", "VARCHAR DEFAULT ''"),
        # v3. `DumpSource.size_for(view)` — the number of bytes the searched
        # view actually exposes. Paired with `format_name` it separates "the
        # secret is gone" from "we only looked at a subset of the process".
        ("size_for_view", "BIGINT DEFAULT 0"),
    ),
}

#: Tables introduced WHOLE (nothing to ALTER — ``CREATE TABLE IF NOT EXISTS``
#: is the entire migration for them). Named for v2, when the mechanism was
#: introduced; ``sweeps`` / ``sweep_units`` joined in v3. A column added to one
#: of these tables AFTER its introducing version must go in
#: :data:`_ADDED_COLUMNS`, not here, or a database that already has the table
#: will never grow it.
_V2_TABLES: Dict[str, Tuple[Tuple[str, str], ...]] = {
    "schema_meta": (
        ("key", "VARCHAR PRIMARY KEY"),
        ("value", "VARCHAR"),
    ),
    # The DENOMINATOR ledger: one row per (corpus run, secret_type) that the
    # run's `keylog.csv` says exists. Survival is a fraction, and its
    # denominator lives in the keylogs, not in the hit table. Materialising it
    # here is what makes the corpus dashboard a DB read instead of a re-walk
    # of thousands of keylog files.
    "expected_secrets": (
        ("expected_id", "VARCHAR PRIMARY KEY"),
        ("run_id", "VARCHAR"),
        ("library", "VARCHAR"),
        ("protocol_version", "VARCHAR"),
        ("library_version", "VARCHAR DEFAULT 'unknown'"),
        ("version_axis", "VARCHAR DEFAULT 'protocol_version'"),
        ("protocol", "VARCHAR DEFAULT ''"),
        ("scenario", "VARCHAR DEFAULT ''"),
        ("run_number", "INTEGER DEFAULT 0"),
        ("secret_type", "VARCHAR"),
        ("identifier_hex", "VARCHAR DEFAULT ''"),
        ("secret_len", "INTEGER DEFAULT 0"),
        ("keylog_path", "VARCHAR DEFAULT ''"),
        ("created_at", "VARCHAR"),
    ),
    # The OBSERVATION ledger, at cell grain: one row per (dump, secret_type)
    # that was actually looked at.
    #
    # `present` is the whole point of this table. A row with `present = FALSE`
    # is the POSITIVE RECORD of "we opened this dump, we looked for this
    # secret, and it was gone"; the ABSENCE OF A ROW means "not attempted".
    # `findings` cannot express that distinction: it is an append-only hit
    # table, so "scanned and the secret was zeroized" and "never opened this
    # dump" are both simply the absence of a row.
    #
    # Do NOT "optimise away" this table by inferring absence from missing
    # `findings` rows. Every un-scanned dump would then render as a confirmed
    # absence, i.e. the dashboard would report zeroization where there is none.
    "survival": (
        ("survival_id", "VARCHAR PRIMARY KEY"),
        ("run_id", "VARCHAR"),
        ("dump_id", "VARCHAR DEFAULT ''"),
        ("library", "VARCHAR"),
        ("protocol_version", "VARCHAR"),
        ("library_version", "VARCHAR DEFAULT 'unknown'"),
        ("scenario", "VARCHAR DEFAULT ''"),
        ("run_number", "INTEGER DEFAULT 0"),
        ("phase", "VARCHAR DEFAULT ''"),
        ("canonical_phase", "VARCHAR DEFAULT ''"),
        ("secret_type", "VARCHAR"),
        ("present", "BOOLEAN"),
        ("first_offset", "BIGINT"),
        ("hit_count", "INTEGER DEFAULT 0"),
        ("method", "VARCHAR DEFAULT ''"),
        ("dump_path", "VARCHAR DEFAULT ''"),
        ("created_at", "VARCHAR"),
    ),
    # -- v3: the SWEEP CONTROL PLANE ---------------------------------------
    #
    # `sweeps` answers "what slice of the corpus does this number cover?" and
    # `sweep_units` answers "how far did it get?". They are placed here, in the
    # one item allowed to move the schema, precisely so the ledger that fills
    # them only ever writes ROWS — a schema change discovered after 18,917
    # units have been swept means re-running the sweep, not patching it.
    #
    # These two tables are the DOCUMENTED EXCEPTION to this class's append-only
    # rule (see :class:`ProjectDB`): a unit row is UPDATEd in place as it moves
    # pending -> running -> done/failed. The rule still holds without exception
    # for the findings tables.
    "sweeps": (
        ("sweep_id", "VARCHAR PRIMARY KEY"),
        # WHAT corpus. `corpus_id` is a stable digest/identifier, `corpus_label`
        # the human name; both, because a label alone is not comparable and a
        # digest alone is not readable.
        ("corpus_id", "VARCHAR DEFAULT ''"),
        ("corpus_label", "VARCHAR DEFAULT ''"),
        # WHICH configuration. Digest of the settings that change results, so
        # two sweeps are comparable only when these match.
        ("config_digest", "VARCHAR DEFAULT ''"),
        # THE FILTER SET — the load-bearing part of this table. A 5-run CI
        # slice and a 2,600-run publication run are otherwise the same shape of
        # rows, and nothing downstream could tell them apart. Recording the
        # bounds is what stops a bounded slice being published as a full-corpus
        # result. 0 / '' mean "unbounded", matching an unfiltered sweep.
        ("max_units", "INTEGER DEFAULT 0"),
        ("max_runs_per_library", "INTEGER DEFAULT 0"),
        # JSON arrays (or ''), not comma-joined strings: a library or version
        # token containing the separator would otherwise re-parse wrongly.
        ("library_filter", "VARCHAR DEFAULT ''"),
        ("version_filter", "VARCHAR DEFAULT ''"),
        # pending / running / completed / failed / cancelled.
        ("status", "VARCHAR DEFAULT 'pending'"),
        ("units_planned", "INTEGER DEFAULT 0"),
        ("created_at", "VARCHAR DEFAULT ''"),
        ("started_at", "VARCHAR DEFAULT ''"),
        ("finished_at", "VARCHAR DEFAULT ''"),
    ),
    "sweep_units": (
        ("sweep_unit_id", "VARCHAR PRIMARY KEY"),
        ("sweep_id", "VARCHAR"),
        ("unit_key", "VARCHAR"),
        # pending / running / done / failed / skipped.
        ("status", "VARCHAR DEFAULT 'pending'"),
        ("inputs_digest", "VARCHAR DEFAULT ''"),
        # WHICH digest produced `inputs_digest` ('size' / 'content' / ...).
        # The level is itself part of the hashed payload, so switching it
        # changes every digest at once; a resume that compared digests without
        # comparing levels would read that as "everything changed" and silently
        # re-sweep the whole corpus.
        ("digest_level", "VARCHAR DEFAULT ''"),
        # Watermark into the append-only results stream: where this unit's
        # record starts and how long it is, so a resume can truncate a partial
        # tail instead of re-reading everything.
        ("result_offset", "BIGINT DEFAULT 0"),
        ("result_bytes", "BIGINT DEFAULT 0"),
        ("attempt", "INTEGER DEFAULT 0"),
        ("created_at", "VARCHAR DEFAULT ''"),
        ("started_at", "VARCHAR DEFAULT ''"),
        ("finished_at", "VARCHAR DEFAULT ''"),
    ),
    # -- v4: the DIFFERENTIAL LEDGER --------------------------------------
    #
    # One row per N-dump comparison. The multi-dump variance workflow is the
    # tool's core feature and until v4 it persisted NOTHING: results were
    # loose `.npy` / `.json` files plus a 30-minute in-process dict
    # (`api/services/consensus_session.py`) that died with the server.
    #
    # THE THRESHOLDS AND THE ALIGNMENT METHOD ARE PART OF THE ROW, not
    # incidental metadata. A four-class histogram is meaningless without the
    # boundaries that produced it, and two histograms computed under different
    # boundaries — or one under ASLR-aware module alignment and one under the
    # flat-offset fallback — are not comparable. Storing them next to the
    # counts is what stops them being compared anyway.
    "consensus_runs": (
        ("consensus_id", "VARCHAR PRIMARY KEY"),
        ("project_id", "VARCHAR DEFAULT ''"),
        # The `analysis_runs` row that produced this comparison, when there is
        # one. Optional: the exploratory path (item A4) has no oracle and no
        # pipeline run behind it, so requiring it would make the headless
        # differential workflow unpersistable.
        ("run_id", "VARCHAR DEFAULT ''"),
        # JSON array, IN BUILD ORDER, not a separator join: a dump path can
        # contain any separator, and the order is load-bearing (the first
        # source supplies `ConsensusVector.reference_bytes`).
        ("dump_paths", "VARCHAR DEFAULT '[]'"),
        ("n_dumps", "INTEGER DEFAULT 0"),
        # How many bytes were actually compared — `min(len(b))` on the flat
        # path, the aligned slice length otherwise.
        ("bytes_compared", "BIGINT DEFAULT 0"),
        # -- alignment provenance (item A1 populates these richly) ---------
        #
        # Defaulted to the FALLBACK rather than to '' so a pre-A1 producer
        # that writes nothing states the truth about today's behaviour
        # (`_build_raw` flat offsets) instead of an empty non-answer.
        ("alignment_method", "VARCHAR DEFAULT 'file_offset'"),
        ("bytes_discarded", "BIGINT DEFAULT 0"),
        ("sizes_differed", "BOOLEAN DEFAULT FALSE"),
        # JSON array of the AlignmentReport warnings (item A1's shape).
        ("alignment_warnings", "VARCHAR DEFAULT '[]'"),
        # -- the class boundaries actually in force ------------------------
        ("invariant_max", "DOUBLE DEFAULT 0.0"),
        ("structural_max", "DOUBLE DEFAULT 200.0"),
        ("pointer_max", "DOUBLE DEFAULT 3000.0"),
        # -- the four-class histogram --------------------------------------
        ("invariant_bytes", "BIGINT DEFAULT 0"),
        ("structural_bytes", "BIGINT DEFAULT 0"),
        ("pointer_bytes", "BIGINT DEFAULT 0"),
        ("key_candidate_bytes", "BIGINT DEFAULT 0"),
        ("created_at", "VARCHAR"),
    ),
    # One row per RANKED CANDIDATE under a `consensus_runs` row.
    #
    # `rank` and the four `score_*` columns are ITEM A3's: it defines the
    # score (class weight, then mean variance, then entropy, then length) and
    # owns what each component means. They are carried here now, defaulted to
    # 0.0, so A3 lands as a producer change and not as a second schema bump —
    # a schema bump discovered after results have been written means
    # re-running the analysis, not patching the file.
    #
    # `rank = 0` means UNRANKED (the column default), which is why
    # :meth:`ProjectDB.candidate_regions` sorts unranked rows LAST rather than
    # first: rank 1 is the best candidate, so a naive ascending sort would put
    # every un-scored row above every scored one.
    "candidate_regions": (
        ("candidate_id", "VARCHAR PRIMARY KEY"),
        ("consensus_id", "VARCHAR"),
        ("offset", "BIGINT"),
        ("length", "INTEGER"),
        # One of :data:`BYTE_CLASSES` — the lower-cased
        # :class:`core.variance.ByteClass` names.
        ("byte_class", "VARCHAR DEFAULT ''"),
        ("mean_variance", "DOUBLE DEFAULT 0.0"),
        ("mean_entropy", "DOUBLE DEFAULT 0.0"),
        ("rank", "INTEGER DEFAULT 0"),
        ("score", "DOUBLE DEFAULT 0.0"),
        ("score_class_weight", "DOUBLE DEFAULT 0.0"),
        ("score_variance_component", "DOUBLE DEFAULT 0.0"),
        ("score_entropy_component", "DOUBLE DEFAULT 0.0"),
        ("score_length_component", "DOUBLE DEFAULT 0.0"),
        ("created_at", "VARCHAR"),
    ),
}

#: Full current column layout per table: the introducing version's columns
#: first, then every later addition in :data:`_ADDED_COLUMNS` order. This is
#: what ``CREATE TABLE`` emits, so a fresh database and a migrated one end up
#: byte-identical in column order.
#:
#: Both source dicts are folded the SAME way. A v3 column added to a v2 table
#: (``survival.status``, ``expected_secrets.sweep_id``) must be appended by the
#: same rule as a v2 column added to a v1 table, or the fresh CREATE and the
#: migrating ALTER disagree on order.
_TABLE_COLUMNS: Dict[str, Tuple[Tuple[str, str], ...]] = {
    table: columns + _ADDED_COLUMNS.get(table, ())
    for table, columns in list(_V1_COLUMNS.items()) + list(_V2_TABLES.items())
}


def _quote_ident(name: str) -> str:
    """Double-quote an identifier so reserved words (``offset``, ``key``) work.

    Only ever called with names from the frozen literals above.
    """
    return '"' + name + '"'


def _create_table_sql(table: str) -> str:
    """``CREATE TABLE IF NOT EXISTS`` generated from :data:`_TABLE_COLUMNS`."""
    body = ", ".join(
        _quote_ident(name) + " " + ddl for name, ddl in _TABLE_COLUMNS[table]
    )
    return "CREATE TABLE IF NOT EXISTS " + _quote_ident(table) + "(" + body + ")"


def _insert_sql(table: str, columns: Tuple[str, ...], *,
                ignore_conflicts: bool = False,
                conflict_target: Optional[Tuple[str, ...]] = None,
                update_columns: Tuple[str, ...] = ()) -> str:
    """Parameterised INSERT naming *columns* explicitly.

    Built by string join from frozen literal identifiers; every VALUE is bound
    through a ``$n`` placeholder, so no caller data reaches the SQL text.

    SECURITY NOTE — bandit cannot see this SQL. B608 (hardcoded_sql_expressions)
    only recognises SQL assembled with ``+``, ``%``, ``.format()`` or an
    f-string; this module builds every statement with ``str.join`` over keyword
    tokens, which that check does not model. A CLEAN BANDIT RUN IS THEREFORE NOT
    EVIDENCE OF SAFETY HERE, and a blanket ``# nosec`` would only make the
    silence look deliberate. The actual safety argument, which a reviewer must
    check by hand on every change to this file, is twofold:

    1. every VALUE is bound as a ``$n`` parameter — no caller data is ever
       interpolated into a statement string; and
    2. every IDENTIFIER comes from the frozen module-level literals
       (:data:`_V1_COLUMNS`, :data:`_ADDED_COLUMNS`, :data:`_V2_TABLES`,
       :data:`_SCHEMA_INDEXES`) and passes through :func:`_quote_ident`.

    With *ignore_conflicts*, a row whose PRIMARY KEY or UNIQUE index already
    exists is skipped instead of raising. That is only safe when the key is
    DETERMINISTIC (see :func:`_row_identity`): with a random uuid key the clause
    would never fire and a re-run would duplicate every row.

    With *update_columns*, a conflicting row is UPDATEd from the incoming one
    instead — ``DO NOTHING`` keeps the STALE row, so a resume that CORRECTS an
    earlier observation (``present = FALSE`` re-observed as ``TRUE``) has its
    correction silently discarded. Only the named columns are overwritten; the
    identity columns keep their stored values, so the update can never move a
    row to a different cell. *conflict_target* names the arbiter index —
    DuckDB requires one as soon as a table has more than one UNIQUE/PRIMARY KEY
    constraint (verified: ``Binder Error: Conflict target has to be provided
    for a DO UPDATE operation when the table has multiple UNIQUE/PRIMARY KEY
    constraints``), and a target that does not exist as an index is a bind
    error, not a silent fallback.
    """
    names = ", ".join(_quote_ident(c) for c in columns)
    holes = ", ".join("$" + str(i) for i in range(1, len(columns) + 1))
    parts = [
        "INSERT", "INTO", _quote_ident(table) + "(" + names + ")",
        "VALUES", "(" + holes + ")",
    ]
    if update_columns:
        parts += ["ON", "CONFLICT"]
        if conflict_target:
            parts.append(
                "(" + ", ".join(_quote_ident(c) for c in conflict_target) + ")")
        parts += ["DO", "UPDATE", "SET", ", ".join(
            _quote_ident(c) + " = EXCLUDED." + _quote_ident(c)
            for c in update_columns)]
    elif ignore_conflicts:
        parts += ["ON", "CONFLICT", "DO", "NOTHING"]
    return " ".join(parts)


def _create_index_sql(name: str, table: str, columns: Tuple[str, ...]) -> str:
    """``CREATE UNIQUE INDEX IF NOT EXISTS`` from frozen literal identifiers."""
    cols = ", ".join(_quote_ident(c) for c in columns)
    return " ".join([
        "CREATE", "UNIQUE", "INDEX", "IF", "NOT", "EXISTS", _quote_ident(name),
        "ON", _quote_ident(table) + "(" + cols + ")",
    ])


def _all_columns(table: str) -> Tuple[str, ...]:
    """Every column name of *table*, in schema order."""
    return tuple(name for name, _ddl in _TABLE_COLUMNS[table])


_SCHEMA_SQL = [_create_table_sql(t) for t in _TABLE_COLUMNS]

#: Uniqueness that is NOT expressible as a single-column PRIMARY KEY, declared
#: as an index rather than a ``UNIQUE(...)`` table constraint on purpose: a
#: table constraint can only be written by ``CREATE TABLE``, so a database that
#: already exists could never acquire one, and the fresh and migrated paths
#: would then disagree about what is unique. ``CREATE UNIQUE INDEX IF NOT
#: EXISTS`` runs identically on both, and DuckDB honours it for
#: ``ON CONFLICT DO NOTHING`` exactly as it honours the PRIMARY KEY.
_SCHEMA_INDEXES: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    # The cell grain of the survival ledger. `survival_id` already dedupes by
    # unit key; this catches the other direction — two different unit keys that
    # resolve to the SAME dump — which is what a re-run with a changed unit-key
    # scheme looks like. Scoped by `sweep_id` so two corpora, or a CI slice and
    # a full run, stay independent rather than the second silently losing every
    # row to the first.
    ("survival_cell_unique", "survival",
     ("sweep_id", "dump_path", "secret_type")),
    ("sweep_units_unit_unique", "sweep_units", ("sweep_id", "unit_key")),
    # The candidate grain: one row per (comparison, offset, length). The
    # PRIMARY KEY is derived from exactly these three columns
    # (:meth:`ProjectDB._candidate_identity`), so this index does not catch a
    # case the key misses — it exists so the arbiter of the writer's
    # ``ON CONFLICT`` is the READABLE natural key rather than a hash, which is
    # what makes "a re-run corrects rather than duplicates" checkable in SQL
    # (``COUNT(*) == COUNT(DISTINCT consensus_id, offset, length)``) instead of
    # only by re-deriving the hash.
    ("candidate_region_unique", "candidate_regions",
     ("consensus_id", "offset", "length")),
)

_SCHEMA_INDEX_SQL = [_create_index_sql(n, t, c) for n, t, c in _SCHEMA_INDEXES]
