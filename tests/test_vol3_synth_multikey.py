"""Multi-key synthesis (R4d): several labelled keys -> ONE plugin.

* ``keys`` entries are checked (labels, key form, oracles); a label's oracle list comes
  from its own ``oracles``, its ``oracle_kind`` shorthand, the ``keys_kind`` preset for
  its role, else the call's ``oracle_kind`` -- in that order;
* the recipe learns one pointer path set per label: a label without a common path (or
  whose key is absent) is refused WITH its reason, the other labels are still emitted;
  none left raises;
* a verify target is judged per label (``LabelJudge``) and is proven when every label is;
* the single-key call keeps its exact result shape and its ``oracle_kind`` requirement;
* every surface forwards ``keys`` / ``keys_kind``. No key reaches an error message.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from memdiver.app import vol3_synth_keys as sk
from memdiver.architect import vol3_recipe as vr
from memdiver.architect import vol3_recipe_multikey as mk
from memdiver.core.service_errors import CapabilityError
from memdiver.engine.pointer_paths import PointerPath

pytest.importorskip("volatility3")

KEYS = {label: hashlib.sha256(label.encode()).digest()
        for label in ("enc_c2s", "mac_c2s", "mac_s2c", "enc_s2c")}
ABSENT = hashlib.sha256(b"in no dump").digest()


@pytest.fixture(autouse=True)
def _isolated_home(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    monkeypatch.setenv("MEMDIVER_HOME", str(tmp_path / "home"))


@pytest.fixture
def dumps(tmp_path):
    """Two flat captures holding every key (filler between them)."""
    paths = []
    for index in range(2):
        filler = hashlib.sha256(b"filler %d" % index).digest() * 8
        path = tmp_path / f"dump{index}.bin"
        path.write_bytes(b"".join(filler + key for key in KEYS.values()) + filler)
        paths.append(str(path))
    return paths


@pytest.fixture
def learned(monkeypatch):
    """Pointer-path learning faked per key: mac_s2c has no common path."""
    def fake(_indexed_sources, keys):
        label = next(label for label, key in KEYS.items() if key == keys[0])
        if label == "mac_s2c":
            return SimpleNamespace(paths=[], reason="sources disagree on every path")
        slot = 0x10 * (1 + list(KEYS).index(label))
        return SimpleNamespace(paths=[PointerPath("dropbear", 0x1000 + slot, (0x18,), 8, 32)],
                               reason=None)
    monkeypatch.setattr(mk._IndexedSources, "learn", fake)


def _oracle(kind, **params):
    return mk.OracleRequest(kind, params)


# -- the recipe -----------------------------------------------------------------------------

def test_one_path_set_per_label_and_a_label_without_one_is_refused(dumps, learned):
    items = [mk.LabelledKey(label, KEYS[label].hex(), (_oracle("derived-state", chain="aes"),))
             for label in KEYS]
    recipe, extras = mk.recipe_from_labelled_pointer_paths(dumps, items, name="memdiver_mk")
    paths = recipe.locators[0].params["paths"]
    assert [p["label"] for p in paths] == ["enc_c2s", "mac_c2s", "enc_s2c"]
    assert all(p["key_length"] == 32 for p in paths)
    assert list(recipe.label_oracles) == ["enc_c2s", "mac_c2s", "enc_s2c"]
    assert recipe.oracle == recipe.label_oracles["enc_c2s"][0]
    assert "sources disagree" in extras["refused_labels"]["mac_s2c"]
    assert recipe.provenance["refused_labels"] == extras["refused_labels"]
    refused = [d for d in extras["diagnostics"] if d["code"] == mk.REFUSED_LABEL_CODE]
    assert [d["details"]["label"] for d in refused] == ["mac_s2c"]
    assert KEYS["enc_c2s"].hex() not in recipe.to_json(), "keys never reach the recipe"


def test_an_absent_key_refuses_only_its_label(dumps, learned):
    items = [mk.LabelledKey("enc_c2s", KEYS["enc_c2s"].hex(), (_oracle("derived-state"),)),
             mk.LabelledKey("enc_s2c", ABSENT.hex(), (_oracle("derived-state"),))]
    recipe, extras = mk.recipe_from_labelled_pointer_paths(dumps, items)
    assert list(recipe.label_oracles) == ["enc_c2s"] and "enc_s2c" in extras["refused_labels"]


def test_no_label_left_raises_with_every_reason(dumps, learned):
    items = [mk.LabelledKey("mac_s2c", KEYS["mac_s2c"].hex(), (_oracle("derived-state"),)),
             mk.LabelledKey("enc_s2c", ABSENT.hex(), (_oracle("derived-state"),))]
    with pytest.raises(vr.NoPointerPathError, match="mac_s2c: .*enc_s2c: "):
        mk.recipe_from_labelled_pointer_paths(dumps, items)



def test_sources_are_opened_and_indexed_once_for_every_label(monkeypatch):
    """N labels over S sources: S opens and S Member/index builds, not N x S."""
    from contextlib import contextmanager

    from memdiver.engine import pointer_alignment, pointer_paths

    opened, built = [], []

    @contextmanager
    def opener(path, **_kw):
        opened.append(path.name)
        yield SimpleNamespace(supports_va_alignment=True,
                              vmas=lambda: [SimpleNamespace(start=0, end=0x1000, name="[heap]")])

    def member(source):
        built.append(source)
        return SimpleNamespace(vmas=[], objects=None)
    monkeypatch.setattr(pointer_alignment, "member_from_source", member)
    monkeypatch.setattr(pointer_paths, "member_from_source", member)
    monkeypatch.setattr(mk, "locate_occurrences", lambda *a, **k: ["occurrence"])
    items = [mk.LabelledKey(label, [KEYS[label].hex()] * 2, (_oracle("derived-state"),))
             for label in KEYS]
    kept, refused = mk._learn_labels(["/a.mdview", "/b.mdview"], items, None, None, None,
                                     opener)
    assert (opened, len(built)) == (["a.mdview", "b.mdview"], 2)
    assert kept == [] and set(refused) == set(KEYS)  # empty memory: no path, said per label

def test_duplicate_labels_and_empty_oracle_lists_are_refused(dumps):
    item = mk.LabelledKey("enc_c2s", KEYS["enc_c2s"].hex(), (_oracle("derived-state"),))
    with pytest.raises(vr.RecipeError, match="unique"):
        mk.recipe_from_labelled_pointer_paths(dumps, [item, item])
    with pytest.raises(vr.RecipeError, match="at least one oracle"):
        mk.LabelledKey("enc_c2s", "00", ())


# -- keys entries ------------------------------------------------------------------------

def _parse(keys, keys_kind=None, oracle_kind="", oracle_params=None):
    return sk.parse_keys(keys, keys_kind=keys_kind, oracle_kind=oracle_kind,
                         oracle_params=oracle_params)


def _kinds(spec):
    return [(o.kind, dict(o.params)) for o in spec.oracles]


def test_the_ssh_preset_fills_enc_and_mac_lists():
    enc, mac = _parse([{"label": "enc_c2s", "key_hex": "11"},
                       {"label": "mac_s2c", "key_hex": "22"}], keys_kind="ssh")
    assert _kinds(enc) == [("derived-state", {"chain": "aes"}),
                           ("packet-residue", {"protocol": "ssh"})]
    assert _kinds(mac) == [("derived-state", {"chain": "hmac-sha256"}),
                           ("packet-residue", {"protocol": "ssh"})]


def test_own_oracles_then_shorthand_then_preset_then_call_default():
    own, short, preset, default = _parse([
        {"label": "enc_c2s", "key_hex": "11", "oracles": [{"kind": "packet-residue"}]},
        {"label": "mac_c2s", "key_hex": "11", "oracle_kind": "derived-state",
         "oracle_params": {"chain": "hmac-sha512"}},
        {"label": "mac_s2c", "key_hex": "11"},
        {"label": "master_key", "key_hex": "11"}],
        keys_kind="ssh", oracle_kind="derived-state", oracle_params={"chain": "hkdf-sha256"})
    assert _kinds(own) == [("packet-residue", {})]
    assert _kinds(short) == [("derived-state", {"chain": "hmac-sha512"})]
    assert _kinds(preset)[0] == ("derived-state", {"chain": "hmac-sha256"})
    assert _kinds(default) == [("derived-state", {"chain": "hkdf-sha256"})]


@pytest.mark.parametrize("keys,kwargs,code", [
    ([], {}, "keys_form"),
    ([{"label": "enc_c2s", "key_hex": "11"}], {}, "oracle_required"),
    ([{"label": "enc_c2s", "key_hex": "11", "oracle_kind": "nope"}], {}, "unknown_oracle"),
    ([{"label": "enc_c2s", "key_hex": "11", "hit": {"offset": 0, "length": 1}}],
     {"keys_kind": "ssh"}, "key_form"),
    ([{"label": "enc_c2s"}], {"keys_kind": "ssh"}, "key_form"),
    ([{"label": "bad;label", "key_hex": "11"}], {"keys_kind": "ssh"}, "keys_form"),
    ([{"label": "enc_c2s", "key_hex": "11", "colour": 1}], {"keys_kind": "ssh"}, "keys_form"),
    ([{"label": "enc_c2s", "key_hex": "11"}] * 2, {"keys_kind": "ssh"}, "keys_form"),
    ([{"label": "enc_c2s", "key_hex": "11"}], {"keys_kind": "tls"}, "unknown_keys_kind"),
])
def test_bad_keys_entries_are_refused_with_a_code(keys, kwargs, code):
    with pytest.raises(CapabilityError) as info:
        _parse(keys, **kwargs)
    assert info.value.code == f"synth.vol3_plugin.{code}"


@pytest.mark.parametrize("single", [{"key_hex": "11"}, {"key_label": "enc_c2s"},
                                    {"full_image_key_hex": "11"}, {"locator": "anchor_regex"}])
def test_keys_refuses_the_single_key_arguments(single):
    args = dict(key_hex="", hit=None, key_label=None, full_image_key_hex="", locator="auto")
    with pytest.raises(CapabilityError):
        sk.refuse_single_key_args(**dict(args, **single))


# -- judging per label -------------------------------------------------------------------

def _row(label, proven, key, offset=1):
    return {"KeyOffset": offset, "PatternOffset": offset, "Proven": proven, "KeyHex": key.hex(),
            "Detail": f"via pointer_path; path {label}; whatever"}


def test_rows_prove_a_label_by_any_of_its_oracles_and_its_expected_key():
    judge = sk.LabelJudge({"enc_c2s": ["derived-state", "packet-residue"],
                           "mac_c2s": ["derived-state"]})
    rows = [_row("enc_c2s", "oracle:packet-residue", KEYS["enc_c2s"]),
            _row("mac_c2s", "oracle:packet-residue", KEYS["mac_c2s"]),  # not in its list
            _row("enc_c2s", "unverified", KEYS["enc_c2s"])]
    hits = judge.rows_proven(rows, None)
    assert [(h["label"], h["proven"]) for h in hits] == [("enc_c2s", "oracle:packet-residue")]
    assert judge.rows_proven(rows, {"enc_c2s": ABSENT}) == []
    verdicts = judge.label_verdicts(hits)
    assert verdicts["enc_c2s"] == {"proven": True, "hits": 1,
                                   "oracles": ["oracle:packet-residue"]}
    assert verdicts["mac_c2s"]["proven"] is False


def test_in_process_hits_are_labelled_by_their_expected_key():
    judge = sk.LabelJudge({"enc_c2s": ["derived-state"], "mac_c2s": ["derived-state"]})
    hit = SimpleNamespace(key_absolute_offset=5, offset=5, proven="oracle:derived-state",
                          key_hex=KEYS["mac_c2s"].hex())
    expected = {"enc_c2s": KEYS["enc_c2s"], "mac_c2s": KEYS["mac_c2s"]}
    assert [h["label"] for h in judge.hits_proven([hit], expected)] == ["mac_c2s"]


def test_a_target_is_proven_only_when_every_label_is():
    from memdiver.app.vol3_synth import _synth_judge_labels

    judge = sk.LabelJudge({"enc_c2s": ["derived-state"], "mac_c2s": ["derived-state"]})
    half = {"status": "proven", "proven": True,
            "proven_hits": [{"label": "enc_c2s", "proven": "oracle:derived-state"}]}
    failed = {"status": "error", "proven": False, "proven_hits": []}
    _synth_judge_labels(judge, [half, failed])
    assert (half["status"], half["proven"]) == ("not_proven", False)
    assert half["labels"]["enc_c2s"]["proven"] and not half["labels"]["mac_c2s"]["proven"]
    assert failed["status"] == "error"


# -- the producer -------------------------------------------------------------------------

def test_one_plugin_for_every_label_with_the_refused_one_reported(dumps, learned, tmp_path):
    from memdiver.services import synthesize_vol3_plugin

    keys = [{"label": label, "key_hex": key.hex()} for label, key in KEYS.items()]
    result = synthesize_vol3_plugin(dump_paths=dumps, name="memdiver_mk_synth", keys=keys,
                                    keys_kind="ssh", verify_on=())
    assert result["keys"]["labels"] == ["enc_c2s", "mac_c2s", "enc_s2c"]
    assert result["keys"]["oracles"]["mac_c2s"] == ["derived-state", "packet-residue"]
    assert "mac_s2c" in result["keys"]["refused"]
    recipe = vr.PluginRecipe.from_dict(result["recipe"])
    assert recipe.label_oracles["enc_s2c"][0].params == {"chain": "aes"}
    assert result["source"].count('KIND = "packet-residue"') == 1
    assert result["self_test"]["error"] is None
    text = json.dumps(result, default=str)
    assert not any(key.hex() in text for key in KEYS.values()), "no key in the result"


def test_a_bad_entry_key_is_refused_without_echoing_it(dumps):
    from memdiver.services import synthesize_vol3_plugin

    secret = "zz" + KEYS["enc_c2s"].hex()
    with pytest.raises(CapabilityError) as info:
        synthesize_vol3_plugin(dump_paths=dumps, name="x_y", keys_kind="ssh", verify_on=(),
                               keys=[{"label": "enc_c2s", "key_hex": secret}])
    assert info.value.code == "synth.vol3_plugin.invalid_key"
    assert KEYS["enc_c2s"].hex() not in str(info.value)


def test_single_key_calls_keep_their_shape_and_their_oracle_requirement(dumps):
    from memdiver.services import synthesize_vol3_plugin

    with pytest.raises(CapabilityError) as info:
        synthesize_vol3_plugin(dump_paths=dumps, name="x_y", key_hex=KEYS["enc_c2s"].hex(),
                               verify_on=())
    assert info.value.code == "synth.vol3_plugin.oracle_required"
    result = synthesize_vol3_plugin(dump_paths=dumps[:1], name="memdiver_single_synth",
                                    key_hex=KEYS["enc_c2s"].hex(), oracle_kind="derived-state",
                                    oracle_params={"chain": "aes"}, verify_on=(),
                                    allow_high_entropy_context=True)
    assert "keys" not in result and "label_oracles" not in result["recipe"]


def test_preflight_checks_keys_without_opening_a_dump(tmp_path):
    from memdiver.app.vol3_synth import preflight_synthesize_vol3_plugin

    with pytest.raises(CapabilityError) as info:
        preflight_synthesize_vol3_plugin(dump_paths=[str(tmp_path / "missing.bin")], name="x",
                                         keys=[{"label": "enc_c2s", "key_hex": "11"}],
                                         keys_kind="nope")
    assert info.value.code == "synth.vol3_plugin.unknown_keys_kind"


# -- surfaces -----------------------------------------------------------------------------

def test_cli_reads_keys_from_a_file_and_forwards_keys_kind(monkeypatch, tmp_path):
    from memdiver.app import tools_pipeline
    from memdiver.cli import _build_parser, _cmd_vol3

    keys = [{"label": "enc_c2s", "key_hex": "11"}]
    keys_file = tmp_path / "keys.json"
    keys_file.write_text(json.dumps(keys))
    seen = {}
    monkeypatch.setattr(tools_pipeline, "synthesize_vol3_plugin",
                        lambda **kw: seen.update(kw) or {"proven": True, "proven_hits": 0,
                                                         "verdicts": [], "diagnostics": []})
    _cmd_vol3(_build_parser().parse_args(
        ["vol3", "synthesize", "d", "--name", "n", "--keys-file", str(keys_file),
         "--keys-kind", "ssh"]))
    assert (seen["keys"], seen["keys_kind"], seen["key_hex"]) == (keys, "ssh", "")
    assert seen["oracle_kind"] == ""


def test_rest_forwards_keys_and_redacts_their_secrets_in_a_job_record():
    from memdiver.api.routers.vol3 import SynthesizeRequest, _synth_kwargs
    from memdiver.api.services.task_manager import REDACTED, redact_secret_params

    keys = [{"label": "enc_c2s", "key_hex": "11", "full_image_key_hex": "22"}]
    kwargs = _synth_kwargs(SynthesizeRequest(dump_paths=["d"], name="n", keys=keys,
                                             keys_kind="ssh"))
    assert (kwargs["keys"], kwargs["keys_kind"], kwargs["oracle_kind"]) == (keys, "ssh", "")
    record = redact_secret_params({"kwargs": kwargs})["kwargs"]["keys"][0]
    assert record["key_hex"] == REDACTED and record["full_image_key_hex"] == REDACTED


def test_mcp_tool_exposes_keys_and_keys_kind():
    import inspect

    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server

    tools = {t.name: t for t in create_server()._tool_manager.list_tools()}
    params = inspect.signature(tools["synthesize_vol3_plugin"].fn).parameters
    assert params["keys"].default is None and params["keys_kind"].default is None
    assert params["oracle_kind"].default == ""
