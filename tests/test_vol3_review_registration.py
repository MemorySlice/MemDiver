from pathlib import Path
from types import SimpleNamespace

import pytest

from memdiver.analysis.case import Case
from memdiver.app.tools_vol3_sources import (
    _resolve_source, register_reviewed_source, registered_source_versions, remove_registered_source,
    vol3_source_get_result, vol3_source_list_result,
)
from memdiver.architect.vol3_recipe import Decoder, Locator, PluginRecipe
from memdiver.core.service_errors import CapabilityError


def test_registration_requires_proof_and_preserves_confirmed_history(tmp_path):
    case = str(Case.init(tmp_path / "review").dir)
    recipe = PluginRecipe("example", "Example", "Review fixture",
                          (Locator("anchor_regex", {"pattern": "01 02 03 04"}),), Decoder(4, 16))
    payload = {"source": "# fixture source\n", "recipe": recipe.to_dict(), "proven": True,
               "verdicts": [{"name": "lab", "proven": True, "proven_hits": [{"offset": 12}]}]}

    with pytest.raises(CapabilityError, match="oracle-confirmed"):
        register_reviewed_source(case, "draft", {**payload, "proven": False}, None)
    assert vol3_source_list_result(case).payload["sources"] == []

    first = register_reviewed_source(case, "run1", payload, None)
    assert first["proof"]["source_run"] == "run1"
    assert first["version"] == 1
    with pytest.raises(CapabilityError, match="Confirm replacement"):
        register_reviewed_source(case, "run2", payload, None)

    second = register_reviewed_source(case, "run2", payload, first["sha256"], first["version"])
    assert second["version"] == 2
    versions = registered_source_versions(case, recipe.name)["versions"]
    assert [(item["version"], item["active"], item["source_run"]) for item in versions] == [
        (2, True, "run2"), (1, False, "run1"),
    ]
    assert all("source" not in item for item in versions)
    assert vol3_source_get_result(case, recipe.name, "synthesized").payload["source"] == payload["source"]
    with pytest.raises(CapabilityError, match="version has changed"):
        remove_registered_source(case, recipe.name, first["sha256"], first["version"])
    assert remove_registered_source(case, recipe.name, second["sha256"], second["version"])["removed"]
    assert vol3_source_list_result(case).payload["sources"] == []
    history = Path(case) / "vol3" / "history"
    assert len(list(history.glob("*.proof.json"))) == 2
    assert len(list(history.glob("*.py"))) == 2
    assert [item["active"] for item in registered_source_versions(case, recipe.name)["versions"]] == [False, False]


def test_selected_source_hash_rejects_changed_source(monkeypatch):
    from memdiver.analysis.plugin_store import sha256_text

    source = "# current source"
    monkeypatch.setattr("memdiver.app.tools_vol3_sources.vol3_source_get_result",
                        lambda *_: SimpleNamespace(payload={"source": source}))
    assert _resolve_source(None, "selected", "/case", sha256_text(source)) == source
    with pytest.raises(CapabilityError, match="Stored plugin changed"):
        _resolve_source(None, "selected", "/case", sha256_text("# previous source"))


def test_field_verifier_uses_each_descriptors_pid_and_own_sample(tmp_path, monkeypatch):
    from memdiver.app.vol3_synth import _SynthSteps, _verify_field_views
    from memdiver.core.image.view_descriptor import ProfileRef, ViewDescriptor, ViewKind
    import memdiver.core.image.context as image_context

    expected = []
    fields = []
    profile = tmp_path / "kernel.json"
    profile.write_text("{}")
    monkeypatch.setattr(image_context, "file_sha256", lambda _: "fixture")
    for pid in (13, 26):
        image = tmp_path / f"field-{pid}.lime"
        image.write_bytes(b"LiME")
        view = tmp_path / f"process-{pid}.mdview"
        ViewDescriptor(str(image), "fixture", ViewKind.PROCESS, pid,
                       ProfileRef(str(profile))).write(view)
        sample = tmp_path / f"sample-{pid}.bin"
        sample.write_bytes(b"fixture")
        expected.append((image, pid, str(sample)))
        fields.append({"view_path": str(view), "sample_path": str(sample)})

    observed = []

    def prove(image, pid, dirs, _steps, *, image_sample, attempts):
        assert dirs == [str(profile)]
        assert attempts == [(None, None, ["--oracle-sample", image_sample])]
        observed.append((image, pid, image_sample))
        return {"status": "proven", "proven": True, "proven_hits": [{}],
                "pid_honoured": pid == 13, "vol_command": "fixture"}

    prover = SimpleNamespace(prove=prove, symbol_dirs=lambda path: [str(path)])
    outcomes = _verify_field_views(prover, fields, _SynthSteps())
    assert observed == expected
    assert [(row["pid"], row["proven"]) for row in outcomes] == [(13, True), (26, False)]
