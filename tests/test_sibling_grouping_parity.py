"""Parity of the two sibling-grouping HOSTS (was: two implementations; open item "Open (S2/S3)").

The in-image differential groups instances of one binary inside ONE image and labels each
group's shape. Since E2-SIBSHAPE the grouping and shape rules exist ONCE, in
``vol3plugins/memdiver/sibling_shape.py`` (stdlib only, Python 3.8), fed with the kernel
evidence of fork lineage that ``vol3plugins/memdiver/sibling_evidence.py`` reads. Two hosts
call it:

* MemDiver: ``memdiver.core.image.siblings.group_siblings`` (capability ``image.siblings``),
  records built from ``TaskFacts``;
* plugin (stock vol): ``vol3plugins/memdiver/page_sharing.py --group``
  (``sibling_groups``), records built from ``Member`` rows.

What can still differ is how each host builds its records (identity, layout, evidence), so
both are fed the SAME process records (adapters below) and must give the same answer
``{frozenset(member pids): shape}``; then the real v2b capture is run through both.

Every former disagreement (E1-SIBPARITY: 10 synthetic + 2 real strict xfails) is resolved:
family split, listener out of the shape, singles kept, start_brk only diagnostic, build-id
borrowed from the exe path and ``same_layout_unrelated`` gone (the layout no longer
decides; kernel evidence does). The one remaining difference is BY DESIGN and not a
parity failure: MemDiver also exposes the policy knobs ``split_families=False``,
``include_parent`` and ``min_members``, the plugin runs the defaults only.

Real parity: the v2b capture (``MEMDIVER_SECRETS_CORPUS``; unset -> skipped). MemDiver's
facts come from one ``collect_task_facts`` walk; the plugin runs once with ``--group`` and
once with ``--group --pairs`` under the stock ``vol`` (``MEMDIVER_VOL3_VOL``, else the
``vol`` beside this interpreter, else PATH) with a fresh ``--cache-path``. Ground truth: the
sidecar's ``siblings[]`` (``expected_shape``; the sidecar's ``reexec`` is ``mixed``).
"""

import collections
import json
import os
import shutil
import subprocess  # nosec B404 - runs the stock vol on a corpus image
import sys
from pathlib import Path

import pytest

pytest.importorskip("volatility3")

from memdiver.core.image import siblings as CORE  # noqa: E402
from memdiver.vol3plugins.memdiver import page_sharing as PLUGIN  # noqa: E402
from memdiver.vol3plugins.memdiver import sibling_shape as RULE  # noqa: E402

REPO = Path(__file__).resolve().parents[1]

# --- shared input + adapters ---------------------------------------------------------------

#: One process (one address space) as both hosts see it. ``exec_id`` is the exec instance
#: (fork keeps it, execve draws a new one); ``layout`` the ASLR draw (ASLR off: one layout
#: for every exec).
Proc = collections.namedtuple(
    "Proc", "pid ppid comm build_id exe start_code start_brk mmap_base start_stack evidence")


def proc(pid, ppid, layout, comm="dropbear", build_id="aa", exe="/usr/sbin/dropbear",
         brk_delta=0, exec_id=None, at_random=None, sid=None):
    """A process whose ASLR draw is ``layout`` and whose exec instance is ``exec_id``
    (default: one draw = one exec)."""
    exec_id = layout if exec_id is None else exec_id
    base = 0x550000000000 + (layout << 24)
    evidence = RULE.Evidence(exe_file=0xFFFF000000 + exec_id,
                             anon_vma_roots=frozenset({0xA0000 + exec_id}),
                             at_random=at_random or "%032x" % (exec_id + 1), sid=sid)
    return Proc(pid, ppid, comm, build_id, exe, base, base + 0x100000 + brk_delta,
                0x7F0000000000 + (layout << 24), 0x7FFC00000000 + (layout << 16), evidence)


def core_facts(procs):
    return [CORE.TaskFacts(p.pid, p.ppid, p.comm, 0x1000 * p.pid,
                           (p.start_code, p.mmap_base, p.start_stack), p.exe, p.build_id,
                           "elf_note" if p.build_id else None, None, p.start_brk, p.evidence)
            for p in procs]


def plugin_members(procs):
    """``Member`` rows as ``page_sharing.make_member`` + ``with_evidence`` build them."""
    out = []
    for p in procs:
        identity = ("build-id:" + p.build_id) if p.build_id else \
            ("exe:" + p.exe) if p.exe else ("comm:" + p.comm)
        layout = tuple(getattr(p, f) for f in PLUGIN.LAYOUT_FIELDS)
        out.append(PLUGIN.Member(p.pid, p.ppid, p.comm, "layer_%d" % p.pid, [], identity,
                                 p.build_id, p.exe, layout, p.evidence))
    return out


def core_answer(facts):
    return {frozenset(m.facts.pid for m in g.members): g.shape
            for g in CORE.group_siblings(facts)}


def plugin_answer(members):
    return {frozenset(m.pid for m in g.members): g.rule.shape
            for g in PLUGIN.sibling_groups(members, split=True)}


def answers(procs):
    return core_answer(core_facts(procs)), plugin_answer(plugin_members(procs))


def fs(*pids):
    return frozenset(pids)


# --- synthetic shapes ----------------------------------------------------------------------

#: name -> (procs, the answer both hosts give)
CASES = {
    # dropbear: listener + 4 forked sessions, one exec.
    "forked": ([proc(100, 1, 1)] + [proc(p, 100, 1) for p in range(101, 105)],
               {fs(100, 101, 102, 103, 104): "forked"}),
    # gocryptfs: 3 daemons, each its own exec (ppid 1 after daemonising); Go zeroes AT_RANDOM.
    "independent": ([proc(p, 1, 2 + i, "gocryptfs", "bb", "/usr/bin/gocryptfs",
                          at_random="0" * 32) for i, p in enumerate((200, 201, 202))],
                    {fs(200, 201, 202): "independent"}),
    # OpenSSH 9.6: listener; 4 re-exec'd monitors (own exec), each with a forked session.
    "mixed_reexec": ([proc(300, 1, 10, "sshd", "cc", "/usr/sbin/sshd")]
                     + [proc(m, 300, 11 + i, "sshd", "cc", "/usr/sbin/sshd")
                        for i, m in enumerate((301, 303, 305, 307))]
                     + [proc(m + 1, m, 11 + i, "sshd", "cc", "/usr/sbin/sshd")
                        for i, m in enumerate((301, 303, 305, 307))],
                     {fs(*range(300, 309)): "mixed"}),
    "single_member": ([proc(400, 1, 20)], {fs(400): "single"}),
    # 10 python3 interpreters running DIFFERENT scripts: one identity (the interpreter's
    # build-id), so one pooled group (a shared limitation of identity-by-binary).
    "interpreter": ([proc(500 + i, 600 + i, 30 + i, "python3", "dd", "/usr/bin/python3.12")
                     for i in range(10)], {fs(*range(500, 510)): "independent"}),
    # Listener + 2 forked sessions + an orphaned session of the same exec (reparented to 1):
    # the evidence (not the ppid) puts it back into its family.
    "orphaned_child": ([proc(700, 1, 40), proc(701, 700, 40), proc(702, 700, 40),
                        proc(703, 1, 40)], {fs(700, 701, 702, 703): "forked"}),
    # PID reuse made the stale ppid chain a cycle: both must terminate and agree.
    "pid_reuse_cycle": ([proc(800, 801, 41), proc(801, 800, 41)], {fs(800, 801): "forked"}),
    # ASLR off (norandmaps / setarch -R): same layout, two separate execs, no lineage.
    "same_layout_unrelated": ([proc(900, 950, 50, exec_id=500), proc(901, 951, 50, exec_id=501)],
                              {fs(900, 901): "independent"}),
    # ASLR off, forked: same layout AND same exec.
    "aslr_off_forked": ([proc(950, 1, 50, exec_id=502), proc(951, 950, 50, exec_id=502),
                         proc(952, 950, 50, exec_id=502)], {fs(950, 951, 952): "forked"}),
    # start_brk differs while the rest agrees (PR_SET_MM/CRIU): the layout is diagnostic.
    "start_brk_only": ([proc(1000, 1, 60), proc(1001, 1000, 60),
                        proc(1002, 1000, 60, brk_delta=0x2000)],
                       {fs(1000, 1001, 1002): "forked"}),
    # Two dropbear listeners (two execs), each with forked sessions (v2b has this).
    "two_families": ([proc(1100, 1, 70), proc(1101, 1100, 70), proc(1102, 1100, 70),
                      proc(1110, 1, 71), proc(1111, 1110, 71), proc(1112, 1110, 71)],
                     {fs(1100, 1101, 1102): "forked", fs(1110, 1111, 1112): "forked"}),
    # One OpenSSH connection: listener + re-exec'd monitor + its forked session.
    "one_reexec_connection": ([proc(1200, 1, 80, "sshd", "cc", "/usr/sbin/sshd"),
                               proc(1201, 1200, 81, "sshd", "cc", "/usr/sbin/sshd"),
                               proc(1202, 1201, 81, "sshd", "cc", "/usr/sbin/sshd")],
                              {fs(1200, 1201, 1202): "forked"}),
    # Forked children have no PTE for the ELF header: build-id borrowed from the exe path.
    "child_without_build_id": ([proc(1300, 1, 90), proc(1301, 1300, 90, build_id=None),
                                proc(1302, 1300, 90, build_id=None)],
                               {fs(1300, 1301, 1302): "forked"}),
    # The evidence disagrees: reported, never resolved silently.
    "conflict": ([proc(1400, 1, 95), proc(1401, 1, 95, at_random="f" * 32)],
                 {fs(1400, 1401): "conflict"}),
}


@pytest.mark.parametrize("name", sorted(CASES))
def test_both_hosts_give_the_same_groups_and_shapes(name):
    procs, agreed = CASES[name]
    core, plugin = answers(procs)
    assert core == plugin == agreed


@pytest.mark.parametrize("name", sorted(CASES))
def test_both_hosts_report_the_same_pair_verdicts(name):
    procs, _agreed = CASES[name]
    core = [p for g in CORE.group_siblings(core_facts(procs)) for p in g.pairs]
    plugin = [p for g in PLUGIN.sibling_groups(plugin_members(procs), split=True)
              for p in g.rule.pairs]
    assert core == plugin


def test_the_policy_knobs_are_memdiver_only_by_design():
    """The plugin runs MemDiver's defaults; the knobs change only MemDiver's answer."""
    procs = CASES["two_families"][0]
    merged = {frozenset(m.facts.pid for m in g.members): g.shape
              for g in CORE.group_siblings(core_facts(procs), split_families=False)}
    assert merged == {fs(1100, 1101, 1102, 1110, 1111, 1112): "mixed"}
    assert plugin_answer(plugin_members(procs)) == CASES["two_families"][1]


# --- real parity on capture v2b ------------------------------------------------------------

_CORPUS = os.environ.get("MEMDIVER_SECRETS_CORPUS", "")
CAPTURE_DIR = Path(_CORPUS) if _CORPUS else Path("/nonexistent")
STEM = "ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic"
#: The plugin's selection (one ``--comm`` with several values: a repeated ``--comm`` keeps
#: only the LAST under stock vol's argparse).
COMMS = ("dropbear", "sshd", "gocryptfs")
#: Sidecar ``expected_shape`` -> the shape both hosts use.
SIDECAR_SHAPE = {"forked": "forked", "independent": "independent", "reexec": "mixed"}
VOL_TIMEOUT_S = 1800

real = pytest.mark.skipif(
    not all((CAPTURE_DIR / f"{STEM}{ext}").is_file()
            for ext in (".lime", ".isf.json", ".secrets.json")),
    reason="set MEMDIVER_SECRETS_CORPUS to the capture v2b directory")


def _stock_vol():
    configured = os.environ.get("MEMDIVER_VOL3_VOL", "")
    beside = Path(sys.executable).with_name("vol")
    return configured or (str(beside) if beside.is_file() else shutil.which("vol"))


def _vol_command(vol):
    return [sys.executable, vol] if vol.endswith(".py") else [vol]


@pytest.fixture(scope="module")
def sidecar():
    rows = json.loads((CAPTURE_DIR / f"{STEM}.secrets.json").read_text())["siblings"]
    by_group = collections.OrderedDict()
    for row in rows:
        by_group.setdefault(row["group"], []).append(row)
    return by_group


@pytest.fixture(scope="module")
def core_walk():
    from memdiver.core.image.context import ImageContext
    image_ctx = ImageContext.build(CAPTURE_DIR / f"{STEM}.lime",
                                   CAPTURE_DIR / f"{STEM}.isf.json")
    facts, parents, _duplicates = CORE.collect_task_facts(image_ctx)
    return [f for f in facts if f.comm in COMMS], parents


@pytest.fixture(scope="module")
def vol_run(tmp_path_factory):
    """``run(*extra)`` -> JSON rows of ``memdiver.page_sharing --comm ... --group <extra>``."""
    vol = _stock_vol()
    if not vol:
        pytest.skip("no stock vol (set MEMDIVER_VOL3_VOL)")
    scratch = tmp_path_factory.mktemp("sibparity")
    (scratch / "symbols" / "linux").mkdir(parents=True)
    (scratch / "symbols" / "linux" / f"{STEM}.json").symlink_to(
        CAPTURE_DIR / f"{STEM}.isf.json")

    def run(*extra):
        cache = scratch / ("cache%d" % len(list(scratch.glob("cache*"))))
        cache.mkdir()
        command = _vol_command(vol) + [
            "-q", "-r", "json", "--cache-path", str(cache), "-s", str(scratch / "symbols"),
            "--offline", "-p", str(REPO / "vol3plugins"), "-f", str(CAPTURE_DIR / f"{STEM}.lime"),
            "memdiver.page_sharing", "--comm", *COMMS, "--group", *extra]
        done = subprocess.run(command, capture_output=True, text=True,  # nosec B603
                              timeout=VOL_TIMEOUT_S, check=False)
        assert done.returncode == 0, done.stderr[-2000:]
        return json.loads(done.stdout)
    return run


@pytest.fixture(scope="module")
def plugin_rows(vol_run):
    """ONE ``memdiver.page_sharing --group`` run under stock vol (about 2 min)."""
    return vol_run()


@pytest.fixture(scope="module")
def plugin_pair_rows(vol_run):
    """ONE ``--group --pairs`` run (no page walk)."""
    return vol_run("--pairs")


def _plugin_real_answer(rows):
    groups = collections.OrderedDict()
    for row in rows:
        number, shape = row["Group"], row["Shape"]
        groups.setdefault(number, (shape, set()))[1].add(row["PID"])
    return {frozenset(pids): shape for shape, pids in groups.values()}


def _group_holding(answer, pids):
    return next(((g, s) for g, s in answer.items() if set(pids) <= g), (None, None))


@real
def test_real_same_processes_and_build_ids(core_walk, plugin_rows):
    """Selection parity: same address spaces; the plugin's page-cache fallback proves the
    build-id of every forked child MemDiver could only inherit from the exe path."""
    facts, _parents = core_walk
    inherited = {f.pid: f for f in CORE.fill_build_ids_from_exe(facts)}
    assert {r["PID"] for r in plugin_rows} == set(inherited)
    for row in plugin_rows:
        build_id = inherited[row["PID"]].build_id
        assert build_id and build_id.startswith(row["BuildId"]), row["PID"]


@real
def test_real_groups_and_shapes_agree(core_walk, plugin_rows):
    facts, _parents = core_walk
    plugin = _plugin_real_answer(plugin_rows)
    print("plugin", {tuple(sorted(g)): s for g, s in plugin.items()})
    assert core_answer(facts) == plugin


@real
def test_real_pair_verdicts_agree(core_walk, plugin_pair_rows):
    """Same relation, same deciding evidence and same E1/E2/E4/E5 for every member pair."""
    facts, _parents = core_walk
    core = {}
    for group in CORE.group_siblings(facts):
        for p in group.pairs:
            core[(p.a, p.b)] = (group.shape, p.relation, p.decided_by) + tuple(
                "-" if v is None else str(v) for v in (p.e1, p.e2, p.e3, p.e4, p.e5))
    plugin = {(r["PID"], r["PeerPID"]): (r["Shape"], r["Relation"], r["DecidedBy"], r["E1"],
                                         r["E2"], r["E3"], r["E4"], r["E5"])
              for r in plugin_pair_rows}
    print("pairs", len(core), collections.Counter(v[1:3] for v in core.values()))
    assert core == plugin
    assert all(v[1] != RULE.CONFLICT for v in core.values())


@real
@pytest.mark.parametrize("side", ["memdiver", "plugin"])
@pytest.mark.parametrize("group", ["dropbear", "gocryptfs", "openssh"])
def test_real_shape_matches_the_sidecar(side, group, sidecar, core_walk, plugin_rows):
    """The group holding every sidecar member has the sidecar's ``expected_shape``."""
    rows = sidecar[group]
    expected = {SIDECAR_SHAPE[r["expected_shape"]] for r in rows}
    assert len(expected) == 1
    facts, _parents = core_walk
    answer = core_answer(facts) if side == "memdiver" else _plugin_real_answer(plugin_rows)
    members, shape = _group_holding(answer, [r["pid"] for r in rows])
    print(side, group, sorted(members or ()), shape)
    assert members is not None, "the sidecar members are not in one group"
    assert shape == expected.pop()
