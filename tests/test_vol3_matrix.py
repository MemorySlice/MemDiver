"""scripts/vol3_matrix.py: the pass rule (fake runner), image discovery rules, resumability, report."""
import importlib.util
import json
import sys
from pathlib import Path

import pytest

from memdiver.engine.vol3_subproc import VolRun

_SPEC = importlib.util.spec_from_file_location(
    "vol3_matrix", Path(__file__).resolve().parents[1] / "scripts" / "vol3_matrix.py")
M = importlib.util.module_from_spec(_SPEC)
sys.modules["vol3_matrix"] = M
_SPEC.loader.exec_module(M)

SSH = M.PluginSpec("memdiver.ssh.SSHKeys", feature="ssh")
DM = M.PluginSpec("linux.dmcrypt.DmCrypt", feature="dmcrypt")


def _image(features=None, stem="debian-10_4.19.0-27-amd64"):
    return M.Image(stem, Path(stem + ".lime"), Path(stem + ".isf.json"), M.kernel_of(stem),
                   "%s (%s)" % (M.kernel_of(stem), stem), "image" if features is None else "secrets",
                   features)


def _run(rows=(), rc=0, err=""):
    return VolRun(argv=(), returncode=rc, rows=list(rows), stderr_tail=err, framework="Volatility 3 Framework 2.27.0")


# --------------------------------------------------------------------------- the pass rule

def test_exit_zero_clean_is_pass():
    assert M.judge(_run([{"Proven": "unverified"}]), SSH, _image()).status == M.PASS


def test_traceback_fails_even_on_exit_zero():
    verdict = M.judge(_run(err="Traceback (most recent call last)\nValueError: boom"), SSH, _image())
    assert verdict.status == M.FAIL and "traceback" in verdict.note


def test_timeout_is_T():
    assert M.judge(None, SSH, _image()).status == M.TIMEOUT


def test_nonzero_exit_with_vol_requirement_message_is_a_refusal():
    err = "Unable to validate the plugin requirements: ['plugins.DmCrypt.kernel']"
    verdict = M.judge(_run(rc=1, err=err), DM, _image())
    assert verdict.status == M.REFUSAL and "plugin requirements" in verdict.note


def test_nonzero_exit_unexplained_fails():
    assert M.judge(_run(rc=2, err="segfault-ish"), DM, _image()).status == M.FAIL


def test_every_row_a_coded_error_is_a_refusal():
    rows = [{"Proven": "error:unsupported-pre-6.1-keyring"}] * 2
    verdict = M.judge(_run(rows), M.PluginSpec("linux.fscrypt.Fscrypt"), _image())
    assert verdict.status == M.REFUSAL and verdict.note == "error:unsupported-pre-6.1-keyring"


def test_exit_zero_with_no_rows_and_a_named_refusal_on_stderr_is_a_refusal():
    err = "memdiver.ssh.SSHKeys refused: it needs a .msl process slice or a Linux image with symbols"
    verdict = M.judge(_run([], err=err), SSH, _image())
    assert verdict.status == M.REFUSAL and "refused" in verdict.note


PS = M.PluginSpec("memdiver.page_sharing.PageSharing", expect_rows=True)


def test_exit_zero_with_no_rows_is_a_silent_empty_failure_for_row_expecting_plugins():
    assert M.judge(_run([]), PS, _image()).status == M.FAIL
    assert M.judge(_run([]), SSH, _image()).status == M.PASS  # SSH may legitimately find nothing


def test_apply_row_floor_flips_stored_empty_passes():
    cells = [{"status": M.PASS, "plugin": PS.name, "rows": 0, "note": ""},
             {"status": M.PASS, "plugin": PS.name, "rows": 3, "note": ""},
             {"status": M.PASS, "plugin": SSH.name, "rows": 0, "note": ""}]
    assert M.apply_row_floor(cells, [PS, SSH]) == 1
    assert [c["status"] for c in cells] == [M.FAIL, M.PASS, M.PASS]


def test_known_limits_turn_only_a_silent_empty_failure_into_a_named_refusal():
    cells = [{"status": M.FAIL, "plugin": "p", "image": "arch", "note": M.SILENT_EMPTY},
             {"status": M.FAIL, "plugin": "p", "image": "arch", "note": "python traceback: x"},
             {"status": M.FAIL, "plugin": "p", "image": "other", "note": M.SILENT_EMPTY}]
    assert M.apply_known_limits(cells, {"arch": "stock pslist returns 0 rows"}) == 1
    assert [c["status"] for c in cells] == [M.REFUSAL, M.FAIL, M.FAIL]
    assert cells[0]["note"].startswith("vol limitation:")


def test_one_error_row_among_others_is_not_a_refusal():
    rows = [{"Proven": "error:x"}, {"Proven": "unverified"}]
    assert M.judge(_run(rows), SSH, _image()).status == M.PASS


@pytest.mark.parametrize("row", [{"Proven": "oracle:ssh-kdf-consistency"}, {"Status": "proven"},
                                 {"Proven": "derived-state:hkdf"}])
def test_proven_on_the_image_corpus_is_a_failure(row):
    verdict = M.judge(_run([row]), SSH, _image())
    assert verdict.status == M.FAIL and verdict.proven == 1


def test_proven_on_a_negative_control_of_a_reference_capture_fails():
    holds_ssh_only = _image(frozenset({"ssh"}), "ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic")
    wg_go = M.PluginSpec("memdiver.wireguard_go.WireGuardGo", feature="wireguard_go")
    assert M.judge(_run([{"Proven": "oracle:x"}]), wg_go, holds_ssh_only).status == M.FAIL


def test_proven_on_a_reference_capture_that_holds_the_target_passes():
    holds_ssh = _image(frozenset({"ssh"}), "ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic")
    assert M.judge(_run([{"Proven": "oracle:x"}]), SSH, holds_ssh).status == M.PASS


def test_the_allowlist_admits_one_plugin_image_pair_only():
    image = _image()
    allow = frozenset({(SSH.name, image.stem)})
    assert M.judge(_run([{"Proven": "oracle:x"}]), SSH, image, allow).status == M.PASS
    assert M.judge(_run([{"Proven": "oracle:x"}]), DM, image, allow).status == M.FAIL


def test_the_allowlist_starts_empty():
    assert M.PROVEN_ALLOWLIST == frozenset()


# --------------------------------------------------------------------------- discovery

def test_kernel_of_reads_major_minor_from_the_stem():
    assert M.kernel_of("debian-10_4.19.0-27-amd64") == "4.19"
    assert M.kernel_of("arista-eos-4.36.1F_5.10.165.Ar") == "5.10"
    assert M.kernel_of("nokernel") == "?"


def test_discover_images_skips_non_x86_missing_isf_and_secrets(tmp_path):
    for stem, isf in [("debian-11_5.10.0-36-amd64", True), ("debian-12_6.1.0-28-arm64", True),
                      ("fedora-40_6.8.5.aarch64", True), ("centos-7_3.10.0-1160", True),
                      ("noisf_6.1.0", False), ("x-secrets-v2b_6.8.0", True)]:
        (tmp_path / (stem + ".lime")).write_bytes(b"")
        if isf:
            (tmp_path / (stem + ".isf.json")).write_text("{}")
    got = [i.stem for i in M.discover_images(tmp_path)]
    assert got == ["centos-7_3.10.0-1160", "debian-11_5.10.0-36-amd64"]  # sorted by kernel


def test_sidecar_features_lists_nonempty_sections_and_ssh_via_siblings(tmp_path):
    side = tmp_path / "s.secrets.json"
    side.write_text(json.dumps({"dmcrypt": [{}], "wireguard": [], "siblings": [{"group": "dropbear"}]}))
    assert M.sidecar_features(side) == frozenset({"dmcrypt", "siblings", "ssh"})


def test_discover_references_needs_lime_isf_and_sidecar(tmp_path):
    stem = M.REFERENCE_STEMS["v2b"]
    (tmp_path / (stem + ".lime")).write_bytes(b"")
    assert M.discover_references(tmp_path) == []
    (tmp_path / (stem + ".isf.json")).write_text("{}")
    (tmp_path / (stem + ".secrets.json")).write_text(json.dumps({"ssh": [{}]}))
    (ref,) = M.discover_references(tmp_path)
    assert ref.features == frozenset({"ssh"}) and ref.corpus == "secrets"


# --------------------------------------------------------------------------- matrix run

def test_run_matrix_is_resumable_and_records_each_cell(tmp_path):
    calls = []

    def runner(plugin, image, tree):
        calls.append((tree, image.stem, plugin.name))
        return _run([{"Proven": "unverified"}])

    store = M.ResultStore(tmp_path / "r.json")
    images = [_image(), _image(stem="centos-7_3.10.0-1160")]
    assert M.run_matrix(["stock"], images, [SSH, DM], runner, store) == 4
    assert M.run_matrix(["stock"], images, [SSH, DM], runner, M.ResultStore(tmp_path / "r.json")) == 0
    assert len(calls) == 4
    assert M.run_matrix(["stock"], images, [SSH, DM, M.PluginSpec("linux.keyring.Keyring")], runner,
                        M.ResultStore(tmp_path / "r.json")) == 2  # only the new plugin


def test_a_crashing_runner_is_a_failed_cell_not_a_dead_matrix(tmp_path):
    def runner(plugin, image, tree):
        raise OSError("disk gone")

    store = M.ResultStore(tmp_path / "r.json")
    M.run_matrix(["stock"], [_image()], [SSH], runner, store)
    (cell,) = store.cells.values()
    assert cell["status"] == M.FAIL and "disk gone" in cell["note"]


# --------------------------------------------------------------------------- report

def test_markdown_table_has_kernel_rows_symbols_and_notes():
    cells = [
        {"tree": "stock", "label": "4.19 (d)", "kernel": "4.19", "plugin": SSH.name, "status": M.PASS,
         "note": "", "framework": "Volatility 3 Framework 2.27.0"},
        {"tree": "stock", "label": "4.19 (d)", "kernel": "4.19", "plugin": DM.name, "status": M.REFUSAL,
         "note": "error:unsupported", "framework": None},
    ]
    text = M.render_markdown(cells, [SSH, DM], show_stems=True)
    assert "| 4.19 (d) | ✓ | R |" in text
    assert "R 4.19 (d) / DmCrypt: error:unsupported" in text and "2.27.0" in text


def test_markdown_hides_image_stems_by_default_and_keeps_reference_tags():
    def cell(label, kernel, corpus, plugin=SSH.name):
        return {"tree": "stock", "label": label, "kernel": kernel, "corpus": corpus, "plugin": plugin,
                "status": M.REFUSAL, "note": "why", "framework": None}
    cells = [cell("6.1 (vendor-x_6.1.0)", "6.1", "image"), cell("4.19 (debian-10_4.19.0)", "4.19", "image"),
             cell("6.1 (vendor-x_6.1.0)", "6.1", "image", DM.name), cell("6.8 (v2b)", "6.8", "secrets")]
    text = M.render_markdown(cells, [SSH, DM])
    assert "vendor-x" not in text and "debian-10" not in text
    assert "| image 1 (kernel 4.19) |" in text and "| image 2 (kernel 6.1) |" in text
    assert "R image 2 (kernel 6.1) / SSHKeys: why" in text and "| 6.8 (v2b) |" in text
    assert "vendor-x" in M.render_markdown(cells, [SSH, DM], show_stems=True)


def test_summarise_counts_per_plugin():
    cells = [{"plugin": "p", "status": M.PASS}, {"plugin": "p", "status": M.FAIL}]
    assert M.summarise(cells)["p"][M.PASS] == 1 and M.summarise(cells)["p"][M.FAIL] == 1
