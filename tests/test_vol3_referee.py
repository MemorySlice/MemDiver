"""Check referee match rules, scoring, and failure reports with a stub runner."""

from __future__ import annotations

import base64
import json
import subprocess
from pathlib import Path

import pytest

from memdiver.engine import vol3_referee as ref
from memdiver.engine.vol3_referee_specs import BUILTIN_SPECS
from memdiver.engine.vol3_subproc import VolRun

KEY_A = "11" * 32
KEY_B = "22" * 32
KEY_FALSE = "ee" * 32


def _truth() -> dict:
    return {
        "schema": "memdiver-secrets-gt/1",
        "dmcrypt": [{"name": "a", "volume_key_hex": KEY_A}, {"name": "b", "volume_key_hex": KEY_B}],
        "wireguard": [{"private_key_b64": base64.b64encode(bytes.fromhex(KEY_A)).decode()}],
        "ssh_tier_a": [{"pid": 77, "keys": {"A": "aa" * 16, "B": "bb" * 16}}],
        "patched_code": [
            {"role": "hook", "pid": 10, "page_va": "0x5000"},
            {"role": "int3", "pid": 11, "page_va": "0x7000"},
            {"role": "control", "pid": 12, "page_va": "0x9000"},
        ],
    }


@pytest.fixture
def corpus(tmp_path):
    root = tmp_path / "corpus"
    root.mkdir()
    (root / "cap1.lime").write_bytes(b"\0")
    (root / "cap1.secrets.json").write_text(json.dumps(_truth()))
    (root / "cap1.isf.json").write_text("{}")
    return root


class FakeRunner:
    """A ``run_vol`` stand-in: canned rows per call, every VolSpec recorded."""

    def __init__(self, rows=(), returncode=0, error=None, framework="Volatility 3 Framework 9.9.9"):
        self.rows, self.returncode, self.error, self.framework = list(rows), returncode, error, framework
        self.specs = []

    def __call__(self, launcher, spec, *, timeout):
        self.specs.append((launcher, spec, timeout))
        if self.error is not None:
            raise self.error
        return VolRun(argv=("vol",), returncode=self.returncode,
                      rows=self.rows if self.returncode == 0 else [],
                      stderr_tail="boom" if self.returncode else "", framework=self.framework)


def _referee(corpus, spec, runner, tmp_path, **kwargs):
    parsed = ref.parse_spec(spec)
    target = ref.PluginTarget("fake.Plugin", (tmp_path,))
    trees = [ref.Tree("stock", "L1")] + ([ref.Tree("alt", "L2")] if kwargs.pop("two", False) else [])
    return ref.referee_corpus(target, parsed, corpus, trees, tmp_path / "work", runner=runner, **kwargs)


def _dmcrypt_spec(**over):
    return dict(BUILTIN_SPECS["linux.dmcrypt"], **over)


def _record(payload):
    [record] = payload["captures"]
    return record


# -- scoring through the match modes ------------------------------------------------


def test_hex_equal_scores_recall_and_counts_false_rows(corpus, tmp_path):
    rows = [{"Key": KEY_A.upper(), "Status": "proven"}, {"Key": KEY_FALSE, "Status": "proven"},
            {"Key": KEY_B, "Status": "unverified"}]
    record = _record(_referee(corpus, _dmcrypt_spec(), FakeRunner(rows), tmp_path))
    assert (record["expected"], record["true_positives"], record["missed"]) == (2, 1, 1)
    assert record["recall"] == 0.5 and record["false_rows"] == 1
    assert record["claims"][0]["false_samples"] == [KEY_FALSE[:16]]  # a prefix, never the whole key


def test_unproven_rows_are_neither_hits_nor_false_rows(corpus, tmp_path):
    rows = [{"Key": KEY_FALSE, "Status": "unverified"}, {"Key": KEY_A, "Status": "rejected"}]
    record = _record(_referee(corpus, _dmcrypt_spec(), FakeRunner(rows), tmp_path))
    assert record["true_positives"] == 0 and record["false_rows"] == 0 and record["recall"] == 0.0


def test_perfect_run_has_recall_one_and_no_false_rows(corpus, tmp_path):
    rows = [{"Key": KEY_A, "Status": "proven"}, {"Key": KEY_B, "Status": "proven"}]
    payload = _referee(corpus, _dmcrypt_spec(), FakeRunner(rows), tmp_path)
    assert (_record(payload)["recall"], _record(payload)["false_rows"]) == (1.0, 0)
    assert ref.claim_check(payload) == []


def test_base64_encoding_compares_both_sides_as_bytes(corpus, tmp_path):
    good = base64.b64encode(bytes.fromhex(KEY_A)).decode()
    rows = [{"LocalPrivate": good, "Status": "proven"}, {"LocalPrivate": "not base64!", "Status": "proven"}]
    record = _record(_referee(corpus, BUILTIN_SPECS["linux.wireguard"], FakeRunner(rows), tmp_path))
    assert record["true_positives"] == 1 and record["false_rows"] == 0  # undecodable cell: no key


def test_contains_mode_matches_a_value_embedded_in_a_row(corpus, tmp_path):
    spec = {"secret_path": "dmcrypt[*].volume_key_hex", "match": "contains", "row_key_column": "Dump"}
    rows = [{"Dump": "key=" + KEY_A + " tail"}, {"Dump": "nothing here"}]
    record = _record(_referee(corpus, spec, FakeRunner(rows), tmp_path))
    assert (record["true_positives"], record["false_rows"], record["missed"]) == (1, 1, 1)


def test_pid_va_mode_keeps_only_wanted_records_and_can_page_align(corpus, tmp_path):
    rows = [{"PID": 10, "PageVA": 0x5000, "Verdict": "patched"},   # hook: hit
            {"PID": 12, "PageVA": 0x9000, "Verdict": "patched"},   # control: a false row
            {"PID": 11, "PageVA": 0x7000, "Verdict": "clean"}]     # int3 but not proven
    record = _record(_referee(corpus, BUILTIN_SPECS["memdiver.page_sharing"], FakeRunner(rows), tmp_path))
    assert (record["expected"], record["true_positives"], record["false_rows"]) == (2, 1, 1)
    aligned = dict(BUILTIN_SPECS["memdiver.page_sharing"]["claims"][0], page_align=True)
    inside = [{"PID": 11, "PageVA": 0x7123, "Verdict": "patched"}]
    record = _record(_referee(corpus, {"claims": [aligned]}, FakeRunner(inside), tmp_path))
    assert record["true_positives"] == 1


def test_proven_values_are_globs_and_a_claim_without_a_proven_column_counts_every_row(corpus, tmp_path):
    spec = {"secret_path": "dmcrypt[*].volume_key_hex", "row_key_column": "Key",
            "proven_column": "Proven", "proven_values": ["oracle:*"]}
    rows = [{"Key": KEY_A, "Proven": "oracle:luks"}, {"Key": KEY_B, "Proven": "rejected"}]
    assert _record(_referee(corpus, spec, FakeRunner(rows), tmp_path))["true_positives"] == 1
    bare = {"secret_path": "dmcrypt[*].volume_key_hex", "row_key_column": "Key"}
    assert _record(_referee(corpus, bare, FakeRunner(rows), tmp_path))["true_positives"] == 2


def test_nothing_expected_is_recall_none_but_false_rows_still_count(corpus, tmp_path):
    spec = {"secret_path": "gocryptfs[*].master_key_hex", "row_key_column": "Key"}
    record = _record(_referee(corpus, spec, FakeRunner([{"Key": KEY_FALSE}]), tmp_path))
    assert record["recall"] is None and record["false_rows"] == 1
    assert any("nothing expected" in p for p in ref.claim_check({"captures": [record]}))


def test_wrong_column_names_are_reported_not_silently_scored_zero(corpus, tmp_path):
    spec = _dmcrypt_spec()
    spec["claims"] = [dict(spec["claims"][0], row_key_column="NoSuchColumn")]
    record = _record(_referee(corpus, spec, FakeRunner([{"Key": KEY_A, "Status": "proven"}]), tmp_path))
    assert record["recall"] == 0.0 and any("NoSuchColumn" in w for w in record["warnings"])


# -- failures are records, never exceptions -------------------------------------------


@pytest.mark.parametrize("runner, expected", [
    (FakeRunner(error=subprocess.TimeoutExpired("vol", 5)), "timeout after 5s"),
    (FakeRunner(returncode=2), "exit 2"),
    (FakeRunner(error=ValueError("not a vol plugin name")), "error: not a vol plugin name"),
    (FakeRunner(error=RuntimeError("stdout over the cap")), "error: stdout over the cap"),
])
def test_a_failed_run_is_a_recall_zero_record(corpus, tmp_path, runner, expected):
    payload = _referee(corpus, _dmcrypt_spec(), runner, tmp_path, timeout=5)
    record = _record(payload)
    assert record["exit_status"] == expected and record["ok"] is False
    assert record["recall"] == 0.0 and record["false_rows"] == 0
    assert any(expected in p for p in ref.claim_check(payload))


# -- corpus discovery ------------------------------------------------------------------


def test_captures_without_sidecar_or_image_are_skipped_with_a_reason(corpus, tmp_path):
    (corpus / "orphan.lime").write_bytes(b"\0")
    (corpus / "noimage.secrets.json").write_text(json.dumps(_truth()))
    (corpus / "badschema.lime").write_bytes(b"\0")
    (corpus / "badschema.secrets.json").write_text('{"schema": "other/1"}')
    (corpus / "garbage.lime").write_bytes(b"\0")
    (corpus / "garbage.secrets.json").write_text("not json")
    payload = _referee(corpus, _dmcrypt_spec(), FakeRunner(), tmp_path)
    reasons = {s["capture"]: s["reason"] for s in payload["skipped"]}
    assert [r["capture"] for r in payload["captures"]] == ["cap1"]
    assert "no ground-truth sidecar" in reasons["orphan"]
    assert "no capture image" in reasons["noimage"]
    assert "unsupported sidecar schema" in reasons["badschema"]
    assert "unreadable sidecar" in reasons["garbage"]


def test_a_corpus_of_only_unsidecarred_images_scores_nothing(tmp_path):
    root = tmp_path / "bare"
    root.mkdir()
    (root / "x.lime").write_bytes(b"\0")
    payload = _referee(root, _dmcrypt_spec(), FakeRunner(), tmp_path)
    assert payload["captures"] == [] and payload["skipped"][0]["capture"] == "x"
    assert ref.claim_check(payload) == ["no capture was scored"]


def test_capture_filter_and_max_captures(corpus, tmp_path):
    (corpus / "other.lime").write_bytes(b"\0")
    (corpus / "other.secrets.json").write_text(json.dumps(_truth()))
    only = _referee(corpus, _dmcrypt_spec(), FakeRunner(), tmp_path, capture_filter=["cap"])
    assert [r["capture"] for r in only["captures"]] == ["cap1"]
    with pytest.raises(ref.RefereeInputError, match="at most 1"):
        _referee(corpus, _dmcrypt_spec(), FakeRunner(), tmp_path, max_captures=1)
    with pytest.raises(ref.RefereeInputError, match="not a directory"):
        _referee(corpus / "nope", _dmcrypt_spec(), FakeRunner(), tmp_path)


# -- how vol is invoked ----------------------------------------------------------------


def test_vol_is_run_per_tree_with_private_cache_symbols_pid_and_gt_args(corpus, tmp_path):
    runner = FakeRunner()
    spec = {"plugin_args": ["--pid", "@gt:ssh_tier_a[*].pid", "--flag"], "claims": [
        {"secret_path": "ssh_tier_a[*].keys.*", "row_key_column": "KeyHex"}]}
    _referee(corpus, spec, runner, tmp_path, two=True, pid_filter=[5, 6], timeout=42)
    runner.specs.sort(key=lambda c: c[0])  # the (capture x tree) runs are concurrent: arrival order varies
    assert [c[0] for c in runner.specs] == ["L1", "L2"] and {c[2] for c in runner.specs} == {42}
    _launcher, vol, _t = runner.specs[0]
    assert vol.plugin == "fake.Plugin" and list(vol.plugin_dirs) == [str(tmp_path)]
    assert list(vol.plugin_args) == ["--pid", "77", "--flag", "--pid", "5", "6"]
    assert vol.cache_path and "work" in str(vol.cache_path)
    from memdiver.engine.vol3_subproc import isf_link_name
    isf = (corpus / "cap1.isf.json").resolve()
    assert (Path(vol.symbol_dirs[0]) / "linux" / isf_link_name(isf)).is_symlink()
    caches = {str(s.cache_path) for _l, s, _t in runner.specs}
    assert len(caches) == 2  # one private cache per tree


def test_builtin_ssh_spec_runs_sshkeys_json_without_a_view(corpus, tmp_path):
    """The ``memdiver.ssh`` spec reads ``KeyHex`` by name: ``-r json`` gives the flat rows, no ``--view``."""
    runner = FakeRunner()
    parsed = ref.parse_spec(BUILTIN_SPECS["memdiver.ssh"])
    target = ref.PluginTarget("memdiver.ssh.SSHKeys", (tmp_path,))
    ref.referee_corpus(target, parsed, corpus, [ref.Tree("stock", "L1")], tmp_path / "work", runner=runner)
    (_launcher, vol, _t), = runner.specs
    assert "--view" not in list(vol.plugin_args)
    assert vol.renderer == "json"


def test_gt_args_that_expand_to_nothing_drop_their_flag():
    assert ref.expand_plugin_args(["--pid", "@gt:missing[*].pid", "--x"], {}) == ["--x"]
    assert ref.expand_plugin_args(["--a", "@gt:k[*]"], {"k": [1, 2]}) == ["--a", "1", "2"]


def test_summary_aggregates_per_tree(corpus, tmp_path):
    rows = [{"Key": KEY_A, "Status": "proven"}]
    payload = _referee(corpus, _dmcrypt_spec(), FakeRunner(rows), tmp_path, two=True)
    assert [s["tree"] for s in payload["summary"]] == ["stock", "alt"]
    assert all((s["expected"], s["true_positives"], s["recall"]) == (2, 1, 0.5) for s in payload["summary"])
    table = "\n".join(ref.render_table(payload))
    assert "1/2 = 0.50" in table and "TOTAL" in table and "9.9.9" in table


def test_claim_check_applies_the_gates_bar(corpus, tmp_path):
    rows = [{"Key": KEY_A, "Status": "proven"}, {"Key": KEY_FALSE, "Status": "proven"}]
    payload = _referee(corpus, _dmcrypt_spec(), FakeRunner(rows), tmp_path)
    problems = ref.claim_check(payload)
    assert any("recall 0.5" in p for p in problems) and any("1 false rows" in p for p in problems)
    assert ref.claim_check(payload, min_recall=0.5, max_false_rows=1) == []


# -- spec grammar ----------------------------------------------------------------------


def test_every_builtin_spec_parses():
    for name, raw in BUILTIN_SPECS.items():
        assert ref.parse_spec(raw).claims, name


@pytest.mark.parametrize("bad, fragment", [
    ({}, "non-empty 'claims'"),
    ({"claims": [{"secret_path": "x", "match": "fuzzy", "row_key_column": "K"}]}, "not one of"),
    ({"claims": [{"secret_path": "x", "encoding": "rot13", "row_key_column": "K"}]}, "encoding"),
    ({"claims": [{"match": "hex_equal", "row_key_column": "K"}]}, "secret_path"),
    ({"claims": [{"secret_path": "x"}]}, "row_key_column is required"),
    ({"claims": [{"secret_path": "x", "match": "pid_va"}]}, "row_pid_column is required"),
    ({"claims": [{"secret_path": "x", "row_key_column": "K", "secret_where": {"a": ["b"]}}]}, "secret_where"),
    ({"claims": ["x"]}, "must be a mapping"),
])
def test_bad_specs_are_refused_with_every_problem(bad, fragment):
    with pytest.raises(ref.RefereeInputError, match=fragment):
        ref.parse_spec(bad)


def test_a_bare_claim_is_a_one_claim_spec():
    spec = ref.parse_spec({"secret_path": "a.b", "row_key_column": "K"})
    assert [c.name for c in spec.claims] == ["a.b"]


def test_builtin_lookup_drops_trailing_class_segments():
    assert ref.lookup_builtin_spec("linux.dmcrypt.DmCrypt") is BUILTIN_SPECS["linux.dmcrypt"]
    assert ref.lookup_builtin_spec("memdiver.ssh.SSHKeys") is BUILTIN_SPECS["memdiver.ssh"]
    assert ref.lookup_builtin_spec("nope.Plugin") is None


def test_spec_files_json_and_toml(tmp_path):
    as_json = tmp_path / "s.json"
    as_json.write_text(json.dumps({"secret_path": "a", "row_key_column": "K"}))
    as_toml = tmp_path / "s.toml"
    as_toml.write_text('[[claims]]\nsecret_path = "a"\nrow_key_column = "K"\n')
    assert ref.parse_spec(ref.load_spec_file(as_json)).claims == ref.parse_spec(ref.load_spec_file(as_toml)).claims
    for bad in (tmp_path / "s.yaml", tmp_path / "broken.json"):
        bad.write_text("x: [")
        with pytest.raises(ref.RefereeInputError):
            ref.load_spec_file(bad)


def test_path_resolution_forms():
    doc = {"a": [{"b": "x"}, {"b": "y"}, {"b": None}], "k": {"A": "1", "B": "2"}, "n": 5}
    assert ref.resolve_path(doc, "a[*].b") == ["x", "y"]
    assert ref.resolve_path(doc, "a[1].b") == ["y"]
    assert ref.resolve_path(doc, "k.*") == ["1", "2"]
    assert ref.resolve_path(doc, "n") == [5] and ref.resolve_path(doc, "missing.x") == []


# -- the shared scorer is the one doing TP/FP/FN -----------------------------------------


def test_scoring_goes_through_artifact_validation(monkeypatch, corpus, tmp_path):
    calls = []
    from memdiver.engine import artifact_validation as av
    real = av.score_capture
    monkeypatch.setattr(ref, "score_capture", lambda *a, **k: calls.append(1) or real(*a, **k))
    _referee(corpus, _dmcrypt_spec(), FakeRunner([{"Key": KEY_A, "Status": "proven"}]), tmp_path)
    assert calls == [1]
