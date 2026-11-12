"""Real-data gate of sibling grouping on the lineage edge cases of capture v2c (LA57).

Sibling grouping decides "forked vs independent" from kernel evidence of fork lineage
(``mm->exe_file`` = E5, shared ``anon_vma`` root = E2, ``AT_RANDOM`` = E1 confirming), one
rule in ``vol3plugins/memdiver/sibling_shape.py`` used by both hosts. Capture v2c plants the
four cases where ppid and ASLR layout point the WRONG way (``lineage_cases[]`` in the
sidecar, written by ``tools/vol3_capture/lineage/lineage_gt.py`` from procfs in the guest):

  L1  ASLR-off unrelated   same ppid, identical layout       -> independent
  L2  ASLR-off forked      parent + 2 forked children        -> forked
  L3  reparented forked    both children ppid 1              -> forked
  L4  reparented unrelated both ppid 1                       -> independent

All 9 members run one binary (one exe inode), so every member pair (36) must be decided by
lineage evidence; members of different cases are independent. Checked on three hosts:
MemDiver's ``image.siblings`` (library), and ``memdiver.page_sharing`` under the stock vol
(``MEMDIVER_VOL3_VOL``, else ``vol`` beside this interpreter, else PATH) and, when
``MEMDIVER_VOL3_ALT_VOL_PY`` names a second ``vol.py``, under that tree. 5-level paging on
stock vol comes from the LA57 stacker in ``vol3plugins/``. Each tree runs twice, in
parallel, without page walk: ``--group --pairs`` (group shapes + in-group pairs) and
``--pairs`` (the whole selection: all 36 pairs).

Measured 2026-11-12: all 36 pairs right on all hosts, every one decided by ``E5+E2`` with
E1 agreeing; about 105 s per vol run (4 in parallel), image.siblings about 8 s.

``MEMDIVER_SECRETS_CORPUS`` unset or the v2c stem missing -> skipped.
"""

import itertools
import json
import os
import shutil
import subprocess  # nosec B404 - runs vol on a corpus image
import sys
from pathlib import Path

import pytest

pytest.importorskip("volatility3")

REPO = Path(__file__).resolve().parents[1]
_CORPUS = os.environ.get("MEMDIVER_SECRETS_CORPUS", "")
CAPTURE_DIR = Path(_CORPUS) if _CORPUS else Path("/nonexistent")
STEM = "ubuntu-24.04-secrets-x86-la57-v2c_6.8.0-136-generic"
IMAGE = CAPTURE_DIR / f"{STEM}.lime"
ISF = CAPTURE_DIR / f"{STEM}.isf.json"
SIDECAR = CAPTURE_DIR / f"{STEM}.secrets.json"
COMM = "lineage_idle"
ALT_VOL_PY = os.environ.get("MEMDIVER_VOL3_ALT_VOL_PY", "")
VOL_TIMEOUT_S = 1800
#: Sidecar expectation -> pair relation and group shape of the rule.
RELATION = {"forked": "same_exec", "independent": "different_exec"}
#: Kernel lineage evidence per sidecar expectation (E5 and E2 must both say it).
LINEAGE = {"forked": "same", "independent": "diff"}
MEMBERS, PAIRS = 9, 36

pytestmark = pytest.mark.skipif(
    not all(p.is_file() for p in (IMAGE, ISF, SIDECAR)),
    reason="set MEMDIVER_SECRETS_CORPUS to the directory holding capture v2c")

HOSTS = ["memdiver", "vol", pytest.param("vol-alt", marks=pytest.mark.skipif(
    not ALT_VOL_PY, reason="set MEMDIVER_VOL3_ALT_VOL_PY to a second vol.py"))]


# --- ground truth ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def cases():
    return json.loads(SIDECAR.read_text())["lineage_cases"]


@pytest.fixture(scope="module")
def truth(cases):
    """``{"pairs": {(a, b): (expected, at_random_equal)}, "groups": {pids: shape}}``."""
    return lineage_truth(cases)


def lineage_truth(cases):
    """``truth`` of a sidecar's ``lineage_cases[]`` (also used by the corpus gate's C-SIB2)."""
    members = [m for case in cases for m in case["members"]]
    by_id = {m["member_id"]: m for m in members}
    pairs = {}
    for a, b in itertools.combinations(sorted(members, key=lambda m: m["pid"]), 2):
        expected = a["expected_relation"][b["member_id"]]
        assert by_id[b["member_id"]]["expected_relation"][a["member_id"]] == expected
        same_random = a["facts"]["at_random"]["hex"] == b["facts"]["at_random"]["hex"]
        pairs[(a["pid"], b["pid"])] = (expected, same_random)
    groups = {frozenset(m["pid"] for m in case["members"]): case["expected"] for case in cases}
    return {"pairs": pairs, "groups": groups}


# --- the three hosts ------------------------------------------------------------------------

def _stock_vol():
    configured = os.environ.get("MEMDIVER_VOL3_VOL", "")
    beside = Path(sys.executable).with_name("vol")
    return configured or (str(beside) if beside.is_file() else shutil.which("vol"))


def _vol_command(vol):
    return [sys.executable, vol] if vol.endswith(".py") else [vol]


@pytest.fixture(scope="module")
def plugin_runs(tmp_path_factory):
    """``{host: {"grouped": rows, "selection": rows}}``: every vol run started at once."""
    trees = {"vol": _stock_vol()}
    if ALT_VOL_PY:
        trees["vol-alt"] = ALT_VOL_PY
    if not trees["vol"]:
        pytest.skip("no stock vol (set MEMDIVER_VOL3_VOL)")
    scratch = tmp_path_factory.mktemp("siblineage")
    (scratch / "symbols" / "linux").mkdir(parents=True)
    (scratch / "symbols" / "linux" / f"{STEM}.json").symlink_to(ISF)
    running = {}
    for (host, vol), (mode, extra) in itertools.product(
            trees.items(), (("grouped", ["--group"]), ("selection", []))):
        cache = scratch / f"cache_{host}_{mode}"
        cache.mkdir()
        command = _vol_command(vol) + [
            "-q", "-r", "json", "--cache-path", str(cache), "-s", str(scratch / "symbols"),
            "--offline", "-p", str(REPO / "vol3plugins"), "-f", str(IMAGE),
            "memdiver.page_sharing", "--comm", COMM, *extra, "--pairs"]
        running[(host, mode)] = subprocess.Popen(  # nosec B603
            command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    out = {}
    for (host, mode), proc in running.items():
        stdout, stderr = proc.communicate(timeout=VOL_TIMEOUT_S)
        assert proc.returncode == 0, (host, mode, stderr[-2000:])
        out.setdefault(host, {})[mode] = json.loads(stdout)
    return out


@pytest.fixture(scope="module")
def memdiver_runs():
    from memdiver.app.tools_image import image_siblings_result

    def run(split):
        return image_siblings_result(str(IMAGE), str(ISF), comm=COMM, accounting=False,
                                     split_families=split).payload
    return {"grouped": run(True), "selection": run(False)}


def _evidence(value):
    return "-" if value is None else str(value)


def _memdiver_view(payload):
    pairs, groups = {}, {}
    for group in payload["groups"]:
        groups[frozenset(m["pid"] for m in group["members"])] = group["shape"]
        for p in group["pairs"]:
            pairs[(p["a"], p["b"])] = (p["relation"], p["decided_by"]) + tuple(
                _evidence(p["evidence"][e]) for e in ("E1", "E2", "E3", "E4", "E5"))
    return pairs, groups


def _plugin_view(rows):
    pairs, members, shapes = {}, {}, {}
    for r in rows:
        pairs[(r["PID"], r["PeerPID"])] = (r["Relation"], r["DecidedBy"], r["E1"], r["E2"],
                                           r["E3"], r["E4"], r["E5"])
        members.setdefault(r["Group"], set()).update((r["PID"], r["PeerPID"]))
        shapes[r["Group"]] = r["Shape"]
    return pairs, {frozenset(pids): shapes[number] for number, pids in members.items()}


@pytest.fixture(scope="module")
def views(request):
    """``view(host)`` -> ``{"grouped": (pairs, groups), "selection": (pairs, groups)}``."""
    def view(host):
        if host == "memdiver":
            runs = request.getfixturevalue("memdiver_runs")
            return {mode: _memdiver_view(p) for mode, p in runs.items()}
        rows = request.getfixturevalue("plugin_runs")[host]
        return {mode: _plugin_view(r) for mode, r in rows.items()}
    return view


# --- the gate -------------------------------------------------------------------------------

def test_the_sidecar_plants_the_traps(cases, truth):
    """The procfs truth makes ppid and layout lie: one binary, L1 shares ppid + layout,
    L3/L4 are all reparented to pid 1."""
    by_case = {c["case"]: c for c in cases}
    assert all(c["consistency"]["ok"] for c in cases), [c["consistency"] for c in cases]
    members = [m for c in cases for m in c["members"]]
    assert len(members) == MEMBERS and len(truth["pairs"]) == PAIRS
    assert len({(m["facts"]["exe"]["dev"], m["facts"]["exe"]["inode"]) for m in members}) == 1
    l1 = by_case["L1"]["consistency"]
    assert l1["shared_ppid"] and l1["layout_equal"] and not l1["at_random_equal"]
    assert by_case["L3"]["consistency"]["ppid_one_all"]
    assert by_case["L4"]["consistency"]["ppid_one_all"]


@pytest.mark.parametrize("host", HOSTS)
def test_every_pair_relation_is_decided_by_lineage_evidence(host, views, truth):
    pairs, _groups = views(host)["selection"]
    assert set(pairs) == set(truth["pairs"])
    for key, (expected, same_random) in sorted(truth["pairs"].items()):
        relation, decided_by, e1, e2, _e3, _e4, e5 = pairs[key]
        print(host, key, expected, relation, decided_by, "E5", e5, "E2", e2, "E1", e1)
        assert relation == RELATION[expected], (key, pairs[key])
        assert decided_by != "none", key
        assert (e5, e2) == (LINEAGE[expected],) * 2, (key, pairs[key])
        assert e1 == ("same" if same_random else "diff"), key


@pytest.mark.parametrize("host", HOSTS)
def test_every_group_shape_matches_its_case(host, views, truth):
    pairs, groups = views(host)["grouped"]
    print(host, {tuple(sorted(g)): s for g, s in groups.items()})
    assert groups == truth["groups"]
    for key, verdict in pairs.items():  # in-group pairs: same verdicts as the full selection
        assert verdict[0] == RELATION[truth["pairs"][key][0]], key
        assert verdict[1] != "none", key


@pytest.mark.parametrize("host", [h for h in HOSTS if h != "memdiver"])
def test_plugin_and_memdiver_give_identical_verdicts(host, views):
    """Same relation, deciding evidence and E1..E5 for every pair, same groups."""
    assert views(host) == views("memdiver")
