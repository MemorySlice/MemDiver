"""R4 step 1: ``.mdview`` proof routing and held-out proofs in ``synthesize_vol3_plugin``.

Unit tests with fakes (no vol, no image). An ``.mdview`` source must never be
scanned as a file (a FileLayer over its JSON descriptor): its proof is a
full-image run of the view's image with the view's ``--pid`` and ISF. A
held-out proof is labelled ``held_out`` only when the proved capture identity
is none of the learned sources'.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from memdiver.app import vol3_synth as vs
from memdiver.core.image.view_descriptor import ProfileRef, ViewDescriptor, ViewKind
from memdiver.core.service_errors import CapabilityError
from memdiver.engine import artifact_validation as av

SHA = "cd" * 32
KIND = "gocryptfs-gcm"
KEYS = [b"\x01" * 32, b"\x02" * 32]


@pytest.fixture
def image(tmp_path):
    (tmp_path / "img.lime").write_bytes(b"\0" * 16)
    (tmp_path / "img.isf.json").write_text("{}")
    return tmp_path / "img.lime"


def _view(directory: Path, pid: int, sha: str = SHA) -> Path:
    desc = ViewDescriptor("img.lime", sha, ViewKind.PROCESS, pid=pid,
                          profile=ProfileRef("img.isf.json"))
    return desc.write(directory / f"{pid}.mdview")


def _verdict(image, proven=True):
    return {"target": vs.SYNTH_TARGET_FULL_IMAGE, "dump_path": str(image), "name": image.name,
            "status": "proven" if proven else "not_proven", "proven": proven,
            "proven_hits": [], "pid_scope": "process", "pid_honoured": True}


@pytest.fixture
def calls(monkeypatch, image):
    """Every ``_synth_verify_full_image`` call, answered with a proven verdict."""
    seen = []

    def fake(**kwargs):
        seen.append(kwargs)
        return _verdict(kwargs["image"])
    monkeypatch.setattr(vs, "_synth_verify_full_image", fake)
    return seen


def _prover(tmp_path, learned_paths, samples=(None, None)):
    return vs._SynthProver(
        tmp_path / "plugins", "m.C", "/pkg", SimpleNamespace(argv=("vol",), cwd=tmp_path), KIND,
        list(KEYS), list(samples), lambda dump, extra, dirs=(): (dump, tuple(extra), tuple(dirs)),
        [], None, vs._synth_learned_identities(learned_paths))


# ----------------------------------------------------------------- source classification

def test_view_source_resolves_image_pid_and_isf(tmp_path, image):
    view = vs._synth_view(_view(tmp_path, 12011), "image_view")
    assert (view.image, view.pid, view.image_sha256) == (image.resolve(), 12011, SHA)
    assert view.isf == (tmp_path / "img.isf.json").resolve()


def test_non_view_sources_are_not_routed(tmp_path):
    msl = tmp_path / "a.msl"
    msl.write_bytes(b"x")
    assert vs._synth_views([msl], ["msl"]) == [None]
    assert vs._synth_views([msl], []) == [None]  # the preflight returns no formats


def test_unreadable_view_descriptor_is_refused(tmp_path):
    bad = tmp_path / "x.mdview"
    bad.write_text("not a view")
    with pytest.raises(CapabilityError) as info:
        vs._synth_view(bad, "image_view")
    assert info.value.code == "synth.vol3_plugin.bad_view"


# ----------------------------------------------------------------- routing

def test_view_is_proven_in_its_image_never_in_process(tmp_path, image, calls, monkeypatch):
    paths = [tmp_path / "a.msl", _view(tmp_path, 12056)]
    paths[0].write_bytes(b"x")
    monkeypatch.setattr(vs, "_synth_run_in_process", lambda _src, path, **_kw: (
        pytest.fail(f"in-process run over {path}") if path.suffix == ".mdview"
        else SimpleNamespace(hits=[], match_count=0, framework_version=(2, 27, 0))))
    prover = _prover(tmp_path, paths, samples=("/s0", "/s1"))
    verdicts = vs._synth_verify_msl(
        "src", paths=paths, keys=KEYS, samples=["/s0", "/s1"], kind=KIND,
        formats=["msl", "image_view"], key_file=None, kem_key_file=None,
        command=lambda dump, extra: vs._synth_display_spec("/p", tmp_path, "m.C", dump, extra),
        route=vs._synth_route_views(prover, vs._synth_views(paths, ["msl", "image_view"])))
    assert [v["target"] for v in verdicts] == ["msl", "full_image"]
    (call,) = calls
    assert call["image"] == image.resolve() and call["pid"] == 12056
    # the view proves ITS key with ITS sample; dump 0's sample is the inlined one
    assert call["attempts"] == [(1, KEYS[1], ["--oracle-sample", str(Path("/s1").resolve())])]
    routed = verdicts[1]
    assert routed["view_path"] == str(paths[1]) and routed["pid"] == 12056
    assert routed["held_out"] is False


def test_view_symbol_dir_links_the_isf_under_linux(tmp_path, image, calls):
    view = _view(tmp_path, 12011)
    prover = _prover(tmp_path, [view])
    route = vs._synth_route_views(prover, vs._synth_views([view], ["image_view"]))
    route(0, view, vs._SynthSteps())
    _dump, _extra, (sym,) = calls[0]["command"](image, [])  # the verdict's -s directories
    (link,) = (Path(sym) / "linux").iterdir()
    assert link.name.endswith("-img.isf.json")
    assert link.resolve() == (tmp_path / "img.isf.json").resolve()


def test_view_attempts_of_dump_zero_use_the_inlined_sample():
    assert vs._synth_view_attempts(0, KEYS[0], ["/s0", "/s1"]) == [(0, KEYS[0], [])]
    assert vs._synth_view_attempts(1, KEYS[1], ["/s0", "/s0"]) == [(1, KEYS[1], [])]


def test_explicit_symbol_dirs_follow_the_views_own(tmp_path):
    prover = _prover(tmp_path, [])._replace(explicit_symbol_dirs=["/extra"])
    isf = tmp_path / "k.json"
    isf.write_text("{}")
    dirs = prover.symbol_dirs(isf)
    assert dirs[1:] == ["/extra"] and (Path(dirs[0]) / "linux").is_dir()
    assert prover.symbol_dirs(None) == ["/extra"]


def test_full_image_attempts_override_replaces_the_default(tmp_path, monkeypatch):
    runs = []
    monkeypatch.setattr(vs, "_synth_image_run", lambda _l, display, **_k: (
        runs.append(display.plugin_args) or ([], "")))
    vs._synth_verify_full_image(
        plugin_dir=tmp_path, target="m.C", image=tmp_path / "i", pid=7, keys=KEYS,
        samples=["/s0", "/s1"], kind=KIND, pkg_dir="/p",
        launcher=SimpleNamespace(argv=("vol",), cwd=tmp_path),
        command=lambda dump, extra: vs._synth_display_spec("/p", tmp_path, "m.C", dump, extra),
        attempts=[(1, KEYS[1], ["--oracle-sample", "/s1"])])
    assert runs == [("--pid", "7", "--oracle-sample", "/s1")]


# ----------------------------------------------------------------- held-out

def test_held_out_pid_is_labelled_held_out(tmp_path, image, calls):
    learned = [_view(tmp_path, 12011), _view(tmp_path, 12056)]
    prover = _prover(tmp_path, learned)
    verdicts = vs._synth_prove_held_out(
        prover, image=image.resolve(), image_sha=SHA, pids=[11970, 12011], symbol_dirs=["/sym"],
        image_sample="/vault", image_key=None, steps=vs._SynthSteps())
    assert [(v["pid"], v["held_out"]) for v in verdicts] == [(11970, True), (12011, False)]
    assert verdicts[0]["capture_identity"] == ["view", SHA, "process", 11970]
    assert [c["pid"] for c in calls] == [11970, 12011]
    assert all(c["image_sample"] == "/vault" for c in calls)



def test_learned_pid_of_a_view_without_sha_is_never_held_out(tmp_path, image, calls):
    """A learned ``.mdview`` with an empty sha is keyed by its image PATH, while the
    proof hashes the image: the learned pid must still come out not held out."""
    learned = [_view(tmp_path, 12011, sha=""), _view(tmp_path, 12056, sha="")]
    prover = _prover(tmp_path, learned)
    views = [vs._synth_view(path, "image_view") for path in learned]
    image_sha = vs._synth_image_sha(image.resolve(), views, prover.learned)
    assert image_sha != str(image.resolve())  # hashed: the two identities differ
    verdicts = vs._synth_prove_held_out(
        prover, image=image.resolve(), image_sha=image_sha, pids=[12011, 11970],
        symbol_dirs=[], image_sample=None, image_key=None, steps=vs._SynthSteps())
    assert [(v["pid"], v["held_out"]) for v in verdicts] == [(12011, False), (11970, True)]

def test_extracted_msl_of_the_held_out_pid_is_not_held_out(tmp_path, image, calls):
    from memdiver.msl.writer import MslWriter

    msl = tmp_path / "p.msl"
    writer = MslWriter(msl)
    writer.add_memory_region(0x1000, b"\xAA" * 4096)
    writer.add_import_provenance(source_format=0xFFFF, tool_name="memdiver", orig_file_size=1,
                                 note=f"physical-image extraction; image_sha256={SHA}; pid=11970")
    writer.add_end_of_capture()
    writer.write()
    (verdict,) = vs._synth_prove_held_out(
        _prover(tmp_path, [msl]), image=image.resolve(), image_sha=SHA, pids=[11970],
        symbol_dirs=[], image_sample=None, image_key=None, steps=vs._SynthSteps())
    assert verdict["held_out"] is False


def test_whole_image_or_unknown_image_is_never_held_out():
    learned = frozenset({av.process_capture_identity(SHA, 1)})
    assert vs._synth_held_out_fields(SHA, None, learned)["held_out"] is False
    assert vs._synth_held_out_fields(None, 2, learned)["held_out"] is False
    assert vs._synth_held_out_fields(SHA, 2, learned)["held_out"] is True


def test_image_sha_prefers_the_views_then_hashes_only_when_needed(tmp_path, image):
    view = vs._synth_view(_view(tmp_path, 12011), "image_view")
    learned_views = frozenset({av.process_capture_identity(SHA, 12011)})
    learned_paths = frozenset({("path", "/a.msl")})
    assert vs._synth_image_sha(image.resolve(), [view], learned_views) == SHA
    other = tmp_path / "copy.lime"
    other.write_bytes(b"\0" * 16)
    import hashlib
    assert vs._synth_image_sha(other, [view], learned_views) == hashlib.sha256(
        b"\0" * 16).hexdigest()
    assert vs._synth_image_sha(other, [view], learned_views, may_hash=False) is None
    assert vs._synth_image_sha(other, [], learned_paths) == str(other)


def test_held_out_proven_summary():
    assert vs._synth_held_out_proven([{"held_out": False, "proven": True}]) is None
    assert vs._synth_held_out_proven([{"held_out": True, "proven": True}]) is True
    assert vs._synth_held_out_proven([{"held_out": True, "proven": False},
                                      {"held_out": True, "proven": True}]) is False


@pytest.mark.parametrize("value, expected", [(None, []), (7, [7]), ([7, 8], [7, 8]),
                                             ((), [])])
def test_prove_pids_forms(value, expected):
    assert vs._synth_prove_pids(value) == expected


@pytest.mark.parametrize("value", [[True], ["7"], [-1], [1.5]])
def test_bad_prove_pids_are_refused(value):
    with pytest.raises(CapabilityError) as info:
        vs._synth_prove_pids(value)
    assert info.value.code == "synth.vol3_plugin.prove_pids"


def test_prove_image_is_the_full_image_or_the_views_one_image(tmp_path, image):
    view = vs._synth_view(_view(tmp_path, 12011), "image_view")
    assert vs._synth_prove_image(None, [view, None]) == image.resolve()
    assert vs._synth_prove_image(str(image), []) == image.resolve()
    with pytest.raises(CapabilityError) as info:
        vs._synth_prove_image(None, [None])
    assert info.value.code == "synth.vol3_plugin.prove_image"


def test_launcher_is_required_only_for_image_work(monkeypatch):
    sentinel = object()
    assert vs._synth_require_launcher(sentinel, None, None, True) is sentinel
    assert vs._synth_require_launcher(None, None, None, False) is None
    from memdiver.app import tools_vol3_dev
    monkeypatch.setattr(tools_vol3_dev, "require_launcher", lambda *a, **k: "L")
    assert vs._synth_require_launcher(None, None, None, True) == "L"


def test_symbols_root_is_a_case_sibling_of_the_plugin_dir(tmp_path):
    (tmp_path / "case").mkdir()
    root = vs._synth_symbols_root(str(tmp_path / "case"), tmp_path / "case/vol3/plugins")
    assert root == (tmp_path / "case" / "vol3" / "symbols").resolve() and root.is_dir()
    assert vs._synth_symbols_root(None, tmp_path / "t_x") == tmp_path / "t_x_symbols"


def test_a_prover_creates_no_symbols_dir_until_a_view_needs_one(tmp_path):
    (tmp_path / "case").mkdir()
    prover = _prover(tmp_path, [])._replace(case_dir=str(tmp_path / "case"))
    assert prover.symbol_dirs(None) == []
    assert not (tmp_path / "case" / "vol3" / "symbols").exists()


# ----------------------------------------------------------------- surfaces forward prove_pids

def test_cli_forwards_repeated_prove_pid(tmp_path):
    from memdiver.cli import _build_parser
    from memdiver.cli.vol3 import _synth_kwargs

    args = _build_parser().parse_args(["vol3", "synthesize", "a.mdview", "--name", "n",
                                       "--oracle-kind", KIND, "--key-hex", "00" * 32,
                                       "--prove-pid", "11970", "--prove-pid", "12011"])
    assert _synth_kwargs(args)["prove_pids"] == [11970, 12011]
    args = _build_parser().parse_args(["vol3", "synthesize", "a.mdview", "--name", "n",
                                       "--oracle-kind", KIND, "--key-hex", "00" * 32])
    assert _synth_kwargs(args)["prove_pids"] is None


def test_rest_forwards_prove_pids_and_runs_them_as_a_job():
    from memdiver.api.routers import vol3 as router

    req = router.SynthesizeRequest(dump_paths=["a.mdview"], name="n", oracle_kind=KIND,
                                   secret_hex="00" * 32, prove_pids=[11970])
    assert router._synth_kwargs(req)["prove_pids"] == [11970]
    assert router._is_synth_job(req) is True
    plain = router.SynthesizeRequest(dump_paths=["a"], name="n", oracle_kind=KIND)
    assert router._synth_kwargs(plain)["prove_pids"] is None
