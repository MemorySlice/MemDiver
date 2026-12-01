"""``pipeline run``'s plugin: one key per capture, the ``auto`` template, coded reasons.

Before: the run handed the synthesizer ONE key (the reference dump's), broadcast to every
dump; the anchor then had one key's copies only and was refused
(``synth.vol3_plugin.high_entropy_context``), and the default ``anchor`` template carried no
oracle (every row ``unverified``); the CLI said only ``plugin=None``. Now each dump's own key
is located by the reference key's anchor and proven (format oracle with the dump's own
sample, else its memory alone), the default ``auto`` template emits the proven plugin, and
anything that prevents it is a coded reason in ``summary["emit"]``, the run's warnings and
the CLI line. The brute-force pool workers no longer repeat the oracle audit line.

The real-sample tests use the bundled gocryptfs pair (public demo keys, samples/samples.json).
"""

from __future__ import annotations

import gzip
import json
import logging
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict

import pytest

from memdiver.app import tools_pipeline_run as T
from memdiver.app.pipeline import emit_peers as P
from memdiver.app.pipeline import emit_proven as EP

REPO = Path(__file__).resolve().parent.parent
SAMPLES = REPO / "samples"
PAIR = ("gocryptfs_aes.msl", "gocryptfs_xchacha.msl")


@pytest.fixture(scope="module")
def pair(tmp_path_factory) -> Dict[str, Any]:
    directory = tmp_path_factory.mktemp("gocryptfs_pair")
    paths = []
    for name in PAIR:
        target = directory / name
        with gzip.open(str(SAMPLES / (name + ".gz")), "rb") as source:
            target.write_bytes(source.read())
        paths.append(str(target))
    meta = json.loads((SAMPLES / "samples.json").read_text())["slices"]
    return {"dumps": paths, "dir": directory,
            "samples": [str(SAMPLES / "gocryptfs_aes.oracle"),
                        str(SAMPLES / "gocryptfs_xchacha.oracle")],
            "keys": [bytes.fromhex(meta["aes"]["master_key_hex"]),
                     bytes.fromhex(meta["xchacha"]["master_key_hex"])]}


# -- emit_peers: each dump's key and the proof it got ---------------------------------------

def test_a_peer_without_a_sample_is_proven_from_its_memory(pair):
    keys = P.dump_keys(pair["keys"][0], pair["dumps"], kind="gocryptfs-gcm", params=None,
                       samples=[pair["samples"][0], None])
    assert [k.proof for k in keys] == [P.PROOF_BRUTE_FORCE, P.PROOF_DERIVED]
    assert keys[1].key == pair["keys"][1] and keys[1].chain == "hkdf-sha256"
    assert keys[1].vas == [0xc00001c2a0, 0xc00001c520]
    assert "key_hex" not in json.dumps(keys[1].to_dict())


def test_a_peer_with_its_own_sample_is_proven_by_the_format_oracle(pair):
    keys = P.dump_keys(pair["keys"][0], pair["dumps"], kind="gocryptfs-gcm", params=None,
                       samples=pair["samples"])
    assert [k.proof for k in keys] == [P.PROOF_BRUTE_FORCE, P.PROOF_FORMAT]
    assert keys[1].key == pair["keys"][1] and keys[1].sample_path == pair["samples"][1]


def test_a_peer_whose_sample_is_another_vaults_gets_no_key(pair):
    keys = P.dump_keys(pair["keys"][0], pair["dumps"], kind="gocryptfs-gcm", params=None,
                       samples=[pair["samples"][0], pair["samples"][0]])
    assert keys[1].proof == P.PROOF_NONE and keys[1].key is None
    assert "none proven" in keys[1].detail


# -- the real pair: a proven plugin by default, proven again under stock vol ----------------

def _vol_rows(plugin_dir: Path, dump: str, cache: Path, *extra: str) -> list:
    cache.mkdir(exist_ok=True)
    proc = subprocess.run(
        [shutil.which("vol"), "-q", "--cache-path", str(cache), "-p",
         "%s;%s" % (REPO / "vol3plugins", plugin_dir), "-f", dump, "memdiver_plugin",
         *extra], capture_output=True, text=True, timeout=600)
    assert proc.returncode == 0, proc.stderr[-2000:]
    head, *rows = [line.split("\t") for line in proc.stdout.splitlines() if "\t" in line]
    return [dict(zip(head, row)) for row in rows]


def test_the_sample_pair_emits_a_proven_plugin_by_default(pair, tmp_path):
    out = T.pipeline_run(dump_paths=pair["dumps"], output_dir=str(tmp_path / "run"),
                         oracle_kind="gocryptfs-gcm", oracle_sample_path=pair["samples"][0])
    emit = out["emit"]
    assert (emit["template"], emit["template_requested"]) == ("proven", "auto")
    assert emit["proven"] is True and emit["proven_hits"] == 4 and out["warnings"] == []
    assert [k["proof"] for k in emit["keys"]] == ["brute_force", "derived_state"]
    plugin = Path(out["plugin_path"])
    assert plugin.is_file() and plugin.parent.name == "emit_plugin"
    if shutil.which("vol") is None:
        pytest.skip("`vol` (volatility3) is not on PATH")
    for dump, extra in ((pair["dumps"][0], ("--oracle-sample", pair["samples"][0])),
                        (pair["dumps"][1], ())):
        rows = _vol_rows(plugin.parent, dump, tmp_path / "cache")
        assert rows and all(r["Proven"].startswith("oracle:") for r in rows), rows
        rows = _vol_rows(plugin.parent, dump, tmp_path / "cache", *extra)
        assert all(r["Proven"].startswith("oracle:") for r in rows)


def test_cli_per_dump_samples_one_audit_line_and_the_plugin_line(pair, tmp_path):
    """Two ``--oracle-sample``: the peer's key is proven by the format oracle; stderr names
    the plugin and its template, and prints the oracle audit line ONCE (the pool workers
    used to repeat it)."""
    out_json = tmp_path / "run.json"
    proc = subprocess.run(
        [sys.executable, "-m", "memdiver.cli", "pipeline", "run", *pair["dumps"],
         "--output-dir", str(tmp_path / "run"), "--oracle-kind", "gocryptfs-gcm",
         "--oracle-sample", pair["samples"][0], "--oracle-sample", pair["samples"][1],
         "-o", str(out_json)], capture_output=True, text=True, timeout=900)
    assert proc.returncode == 0, proc.stderr[-3000:]
    assert proc.stderr.count("loaded oracle") == 1, proc.stderr
    plugin = tmp_path / "run" / "emit_plugin" / "memdiver_plugin.py"
    assert f"plugin={plugin} template=proven" in proc.stderr
    emit = json.loads(out_json.read_text())["emit"]
    assert [k["proof"] for k in emit["keys"]] == ["brute_force", "format_oracle"]
    assert emit["proven"] is True


# -- coded reasons (mocked synthesis / peers) ------------------------------------------------

class _Ctx:
    task_id = "t"

    def __init__(self) -> None:
        self.events: list = []

    def emit(self, event: str, **fields: Any) -> None:
        self.events.append((event, fields))

    def is_cancelled(self) -> bool:
        return False


@pytest.fixture
def stage(monkeypatch, tmp_path):
    """The emit stage over fake hits, with fake peers / synthesis / anchor emitter."""
    from memdiver.app.pipeline import pipeline_runner as R
    from memdiver.engine.resources.builtin_oracle import BUILTIN_ORACLE_PATH
    hits = tmp_path / "hits.json"
    hits.write_text(json.dumps({"hits": [{"offset": 0, "length": 32, "key_hex": "ab" * 32}]}))
    state: Dict[str, Any] = {"peer": P.DumpKey(1, "d1", P.PROOF_DERIVED, "ds", b"\x01" * 32,
                                               chain="hkdf-sha256"), "synth": []}

    def keys(reference_key, dump_paths, **kw):
        return [P.DumpKey(0, dump_paths[0], P.PROOF_BRUTE_FORCE, "bf", reference_key, "/s0"),
                state["peer"]]

    def anchor(**kw):
        out = Path(kw["output_dir"])
        out.mkdir(parents=True, exist_ok=True)
        for suffix in (".py", "_fields.json", ".yar"):
            (out / (kw["name"] + suffix)).write_text("#\n")
    monkeypatch.setattr(P, "dump_keys", keys)
    monkeypatch.setattr("memdiver.app.tools_pipeline.emit_plugin", anchor)

    def run(template: str, oracle_path=BUILTIN_ORACLE_PATH,
            config=None) -> Dict[str, Any]:
        summary: Dict[str, Any] = {}
        config = config or {"resource_type": "format:gocryptfs-gcm"}
        out = R._run_emit_plugin(hits, tmp_path / "ref.bin",
                                 {"name": "plug", "template": template}, ctx=_Ctx(),
                                 artifact_dir=tmp_path / "art", artifacts=[],
                                 proven=EP.ProvenEmitInputs(["d0", "d1"], Path(oracle_path),
                                                            config, summary))
        return {"plugin": out, "emit": summary.get("emit"),
                "warnings": EP.emit_warnings(summary.get("emit"))}
    state["run"] = run
    return state


def test_auto_without_a_second_key_falls_back_with_single_capture(stage):
    stage["peer"] = P.DumpKey(1, "d1", P.PROOF_NONE, "none proven")
    out = stage["run"]("auto")
    emit = out["emit"]
    assert out["plugin"].name == "plug.py" and emit["template"] == "anchor"
    assert emit["fallback"]["code"] == EP.FALLBACK_ANCHOR == "pipeline.emit.anchor_fallback"
    assert emit["fallback"]["cause"] == EP.REFUSAL_SINGLE_CAPTURE
    assert emit["fallback"]["severity"] == "warning"
    assert [w["code"] for w in out["warnings"]] == [EP.FALLBACK_ANCHOR]
    assert [k["proof"] for k in emit["keys"]] == ["brute_force", "none"]


def test_explicit_proven_refuses_and_never_falls_back(stage):
    stage["peer"] = P.DumpKey(1, "d1", P.PROOF_NONE, "none proven")
    out = stage["run"]("proven")
    assert out["plugin"] is None and out["emit"]["refusal"]["code"] == EP.REFUSAL_SINGLE_CAPTURE
    assert [w["code"] for w in out["warnings"]] == [EP.REFUSAL_SINGLE_CAPTURE]


def test_auto_reports_a_synthesis_refusal_as_its_cause(stage, monkeypatch):
    from memdiver.core.service_errors import CapabilityError, ErrorCategory

    def refuse(**kw):
        raise CapabilityError("no", category=ErrorCategory.PRECONDITION,
                              code="synth.vol3_plugin.high_entropy_context")
    monkeypatch.setattr("memdiver.app.vol3_synth.synthesize_vol3_plugin", refuse)
    fallback = stage["run"]("auto")["emit"]["fallback"]
    assert fallback["cause"] == EP.REFUSAL_SYNTHESIS
    assert fallback["cause_detail"] == "synth.vol3_plugin.high_entropy_context"


def test_auto_with_a_byo_oracle_is_an_info_fallback(stage):
    out = stage["run"]("auto", oracle_path="/o/byo.py", config={"resource_type": "x"})
    assert out["emit"]["fallback"]["cause"] == EP.REFUSAL_NOT_FORMAT_ORACLE
    assert out["emit"]["fallback"]["severity"] == "info" and out["warnings"] == []


def test_a_memory_proven_peer_synthesizes_a_labelled_key_with_both_oracles(stage, monkeypatch):
    seen = []

    def synth(**kw):
        seen.append(kw)
        raise RuntimeError("stop")
    monkeypatch.setattr("memdiver.app.vol3_synth.synthesize_vol3_plugin", synth)
    with pytest.raises(RuntimeError):
        stage["run"]("proven")
    (entry,) = seen[0]["keys"]
    assert entry["key_hex"] == ["ab" * 32, "01" * 32]
    assert [o["kind"] for o in entry["oracles"]] == ["gocryptfs-gcm", "derived-state"]
    assert entry["oracles"][1]["params"] == {"chain": "hkdf-sha256"}


def test_an_unproven_plugin_is_a_warning():
    record = {"template": "proven", "proven": False, "targets": ["a", "b"],
              "proven_targets": ["a"]}
    [warning] = EP.emit_warnings(record)
    assert warning["code"] == EP.SELF_TEST_UNPROVEN and "1 of 2" in warning["message"]
    assert EP.emit_warnings(dict(record, proven=True, proven_targets=["a", "b"])) == []


def test_cli_plugin_text():
    from memdiver.cli.pipeline_run import plugin_text
    assert plugin_text({"plugin_path": "/p.py", "emit": {"template": "proven"}}) == \
        "plugin=/p.py template=proven"
    assert plugin_text({"plugin_path": "/p.py", "emit": None}) == "plugin=/p.py template=anchor"
    refused = {"plugin_path": None, "emit": {"refusal": {"code": "c.x", "message": "why"}}}
    assert plugin_text(refused) == "plugin=none [c.x] why"


def test_library_per_dump_samples_are_checked(tmp_path):
    dumps = []
    for i in range(2):
        dumps.append(str(tmp_path / f"d{i}.bin"))
        Path(dumps[-1]).write_bytes(bytes(64))
    from memdiver.core.service_errors import CapabilityError
    with pytest.raises(CapabilityError, match="one entry per dump"):
        T.pipeline_run(dump_paths=dumps, output_dir=str(tmp_path / "o"),
                       oracle_kind="gocryptfs-gcm", oracle_samples=["/x"])
    with pytest.raises(CapabilityError, match="needs a format oracle"):
        T.pipeline_run(dump_paths=dumps, output_dir=str(tmp_path / "o"),
                       oracle_path="/o.py", oracle_samples=[None, None])


# -- the oracle audit line: once per run ------------------------------------------------------

def test_an_audited_reload_logs_at_debug(tmp_path, caplog):
    from memdiver.engine.oracle import load_oracle
    src = tmp_path / "o.py"
    src.write_text("def verify(c): return True\n")
    src.chmod(0o600)
    with caplog.at_level(logging.DEBUG, logger="memdiver.engine.oracle"):
        load_oracle(src, sandbox=False, audited=True)
    levels = [r.levelno for r in caplog.records if "loaded oracle" in r.getMessage()]
    assert levels == [logging.DEBUG]


def test_brute_force_workers_load_the_oracle_audited(monkeypatch):
    from memdiver.engine import brute_force as BF
    seen = []
    monkeypatch.setattr(BF, "install_parent_death_watchdog", lambda: None)
    monkeypatch.setattr(BF, "load_oracle", lambda *a, **kw: seen.append(kw) or (lambda c: 0))
    BF._worker_init("/o.py", {})
    assert seen == [{"sandbox": False, "audited": True}]
