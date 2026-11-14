"""vol3plugins/memdiver/sibling_shape.py: the ONE sibling grouping/shape rule set (pure).

Both hosts run it: the stock-vol plugin ``memdiver.page_sharing --group`` and MemDiver's
``image.siblings`` (tests/test_sibling_grouping_parity.py checks they feed it alike). Every
rule branch is pinned here on hand-made records; the evidence values mirror what
tests/test_vol3plugins_sibling_evidence.py reads from kernel structures.
"""
import pytest

from memdiver.vol3plugins.memdiver import sibling_shape as S

GO_ZERO = "0" * 32


def ev(exec_id=None, roots=None, at_random=None, files=None, sid=None):
    """Evidence of one exec instance ``exec_id`` (``None`` fields = unreadable)."""
    return S.Evidence(
        exe_file=None if exec_id is None else 0xFFFF0000 + exec_id,
        anon_vma_roots=frozenset({0xA000 + exec_id}) if roots is None and exec_id is not None
        else roots,
        at_random=("%032x" % (exec_id + 1)) if at_random is None and exec_id is not None
        else at_random,
        files=files, sid=sid)


def rec(pid, ppid, evidence=None, build_id="aa", exe="/usr/sbin/x", comm="x", layout=(1, 2, 3, 4)):
    return S.Record(pid, ppid, comm, exe, build_id, "elf_note" if build_id else None, layout,
                    evidence)


def relation(a, b, shared_anon=None):
    verdict = S.pair_relation(a, b, shared_anon)
    return verdict.relation, verdict.decided_by


def shapes(records, **kwargs):
    return [(g.family_root, g.shape, [m.record.pid for m in g.members])
            for g in S.group_siblings(records, **kwargs)]


# --- pair relation --------------------------------------------------------------------------

def test_same_exec_from_exe_file_and_anon_vma_root_with_at_random_confirming():
    verdict = S.pair_relation(rec(2, 1, ev(1)), rec(1, 0, ev(1)))
    assert (verdict.a, verdict.b) == (1, 2)  # ordered by pid
    assert (verdict.relation, verdict.decided_by) == (S.SAME_EXEC, "E5+E2")
    assert (verdict.e1, verdict.e2, verdict.e3, verdict.e5) == ("same", "same", None, "same")


def test_different_exec_needs_exe_file_and_anon_vma_disjoint():
    assert relation(rec(1, 0, ev(1)), rec(2, 0, ev(2))) == (S.DIFFERENT_EXEC, "E5+E2")


def test_either_alone_decides_when_the_other_is_unreadable():
    only_e5 = ev(1, roots=frozenset())
    assert relation(rec(1, 0, only_e5), rec(2, 0, ev(1))) == (S.SAME_EXEC, "E5")
    no_exe = S.Evidence(anon_vma_roots=frozenset({7, 8}))
    assert relation(rec(1, 0, no_exe), rec(2, 0, S.Evidence(anon_vma_roots=frozenset({8})))) == (
        S.SAME_EXEC, "E2")
    assert relation(rec(1, 0, ev(1, roots=frozenset())), rec(2, 0, ev(2))) == (
        S.DIFFERENT_EXEC, "E5")


@pytest.mark.parametrize("a, b, decided_by", [
    # E5 equal but E2 disjoint (e.g. PR_SET_MM_EXE_FILE, or a stale anon_vma)
    (ev(1), ev(1, roots=frozenset({0xBEEF})), "E5=same,E2=diff"),
    # E5 differs but E2 shares a root
    (ev(1), S.Evidence(exe_file=0xFFFF0009, anon_vma_roots=frozenset({0xA001})),
     "E2=same,E5=diff"),
    # both say same_exec, non-zero AT_RANDOM differs
    (ev(1), ev(1, at_random="%032x" % 99), "E5+E2=same,E1=diff"),
    # both say different_exec, non-zero AT_RANDOM equal
    (ev(1), ev(2, at_random="%032x" % 2), "E5+E2=diff,E1=same"),
])
def test_conflict_is_reported_never_picked(a, b, decided_by):
    assert relation(rec(1, 0, a), rec(2, 0, b)) == (S.CONFLICT, decided_by)
    assert S.group_shape([S.SAME_EXEC, S.CONFLICT], 3) == "conflict"


def test_go_zeroed_at_random_is_no_evidence_but_e5_e2_still_decide():
    go = [rec(p, 1, ev(p, at_random=GO_ZERO)) for p in (11, 12)]
    verdict = S.pair_relation(*go)
    assert (verdict.relation, verdict.e1) == (S.DIFFERENT_EXEC, None)
    zero_vs_real = S.pair_relation(rec(1, 0, ev(1, at_random=GO_ZERO)), rec(2, 0, ev(1)))
    assert (zero_vs_real.relation, zero_vs_real.e1) == (S.SAME_EXEC, None)
    assert not S.at_random_is_evidence(GO_ZERO) and not S.at_random_is_evidence("ab")
    assert S.at_random_is_evidence("%032x" % 5)


def test_at_random_decides_alone_when_e5_and_e2_are_unreadable():
    same, other = S.Evidence(at_random="%032x" % 7), S.Evidence(at_random="%032x" % 8)
    assert relation(rec(1, 0, same), rec(2, 0, same)) == (S.SAME_EXEC, "E1")
    assert relation(rec(1, 0, same), rec(2, 0, other)) == (S.DIFFERENT_EXEC, "E1")


def test_shared_anonymous_frames_are_consulted_last_and_positive_only():
    asked = []

    def shared_anon(a, b):
        asked.append((a, b))
        return {(1, 2): 9}.get((a, b), 0)

    bare = S.Evidence()
    assert relation(rec(1, 0, bare), rec(2, 0, bare), shared_anon) == (S.SAME_EXEC, "E3")
    assert relation(rec(1, 0, bare), rec(3, 0, bare), shared_anon) == (S.DIFFERENT_EXEC, "none")
    assert relation(rec(1, 0, ev(1)), rec(2, 0, ev(1)), shared_anon)[0] == S.SAME_EXEC
    assert asked == [(1, 2), (1, 3)]  # never asked when E5/E2/E1 decide
    assert S.pair_relation(rec(1, 0, bare), rec(2, 0, bare), shared_anon).e3 == 9


def test_no_evidence_at_all_is_independent():
    assert relation(rec(1, 0), rec(2, 0)) == (S.DIFFERENT_EXEC, S.NO_EVIDENCE)
    assert relation(rec(1, 0), rec(2, 0), lambda a, b: None) == (S.DIFFERENT_EXEC, "none")


def test_shared_struct_file_is_reported_but_never_decides():
    log = frozenset({0xF11E})
    reexec = S.pair_relation(rec(1, 0, ev(1, files=log)), rec(2, 1, ev(2, files=log | {3})))
    assert (reexec.relation, reexec.e4) == (S.DIFFERENT_EXEC, 1)


# --- the user's acceptance shapes -----------------------------------------------------------

def test_forked_listener_with_sessions():
    items = [rec(100, 1, ev(1))] + [rec(p, 100, ev(1)) for p in (101, 102, 103)]
    (group,) = S.group_siblings(items)
    assert (group.family_root, group.shape, group.pair_counts) == (100, S.FORKED, {"same_exec": 3})
    assert [(m.record.pid, m.role, m.analysed) for m in group.members][:2] == [
        (100, S.ROLE_LISTENER, False), (101, S.ROLE_CHILD, True)]
    assert len(group.pairs) == 6  # every member pair is listed for audit


def test_independent_daemons_pooled():
    items = [rec(p, 1, ev(p, sid=p)) for p in (200, 201, 202)]
    assert shapes(items) == [(None, S.INDEPENDENT, [200, 201, 202])]


def test_openssh_reexec_family_is_mixed():
    items = [rec(300, 1, ev(0, files=frozenset({0x10})))]
    for i, mon in enumerate((301, 303, 305), start=1):
        items += [rec(mon, 300, ev(i, files=frozenset({0x10}))), rec(mon + 1, mon, ev(i))]
    (group,) = S.group_siblings(items)
    assert (group.family_root, group.shape) == (300, S.MIXED)
    assert group.pair_counts == {"same_exec": 3, "different_exec": 12}
    assert {m.role for m in group.members if m.record.pid in (301, 303, 305)} == {
        S.ROLE_INTERMEDIATE}


def test_single_is_kept_and_labelled():
    assert shapes([rec(400, 1, ev(1))]) == [(None, S.SINGLE, [400])]
    assert shapes([rec(400, 1, ev(1)), rec(401, 400, ev(1))]) == [(400, S.SINGLE, [400, 401])]
    assert S.group_siblings([rec(400, 1, ev(1))], min_members=2) == []


def test_reparented_forked_child_is_decided_by_evidence_and_rejoins_its_family():
    """ppid 1 (the parent died / a subreaper took it): evidence links it, not the ppid."""
    items = [rec(700, 1, ev(1)), rec(701, 700, ev(1)), rec(702, 700, ev(1)), rec(703, 1, ev(1))]
    assert shapes(items) == [(700, S.FORKED, [700, 701, 702, 703])]
    (group,) = S.group_siblings(items)
    assert {m.record.pid: m.role for m in group.members}[703] == S.ROLE_STANDALONE
    alone = [rec(800, 1, ev(1)), rec(801, 1, ev(1))]  # both reparented, no ppid link at all
    assert shapes(alone) == [(800, S.FORKED, [800, 801])]


def test_aslr_off_unrelated_execs_with_one_layout_are_independent():
    items = [rec(900, 950, ev(1)), rec(901, 951, ev(2))]  # same layout (1, 2, 3, 4)
    (group,) = S.group_siblings(items)
    assert (group.shape, group.layout_clusters) == (S.INDEPENDENT, [[900, 901]])


def test_aslr_off_forked_siblings_are_forked():
    items = [rec(1000, 1, ev(1)), rec(1001, 1000, ev(1)), rec(1002, 1000, ev(1))]
    assert shapes(items) == [(1000, S.FORKED, [1000, 1001, 1002])]


def test_mixed_and_conflict_group_shapes():
    assert S.group_shape([S.SAME_EXEC, S.DIFFERENT_EXEC], 3) == S.MIXED
    assert S.group_shape([S.SAME_EXEC, S.DIFFERENT_EXEC, S.CONFLICT], 3) == S.CONFLICT
    assert S.group_shape([], 1) == S.SINGLE and S.group_shape([], 0) == S.SINGLE
    clash = [rec(1, 0, ev(1)), rec(2, 1, ev(1, roots=frozenset({0xBEEF})))]
    (group,) = S.group_siblings(clash, include_parent=True)
    assert group.shape == "conflict" and group.pair_counts == {"conflict": 1}


# --- identity, families, roles, layout ------------------------------------------------------

def test_identity_precedence_and_build_id_borrowed_once_unambiguous():
    assert S.identity(rec(1, 0)) == ("build_id", "aa")
    assert S.identity(rec(1, 0, build_id=None)) == ("exe_path", "/usr/sbin/x")
    assert S.identity(rec(1, 0, build_id=None, exe=None)) == ("comm", "x")
    filled = S.fill_build_ids([rec(1, 0), rec(2, 1, build_id=None)])
    assert (filled[1].build_id, filled[1].build_id_source) == ("aa", "inferred_from_exe")
    two = S.fill_build_ids([rec(1, 0), rec(2, 0, build_id="bb"), rec(3, 1, build_id=None)])
    assert two[2].build_id is None


def test_only_members_of_a_shared_identity_need_evidence():
    items = [rec(1, 0), rec(2, 1, build_id=None), rec(3, 0, build_id="cc", exe="/bin/y")]
    assert S.pids_needing_evidence(items) == [1, 2]


def test_families_link_by_ppid_session_shared_file_and_same_exec():
    a, b = rec(10, 1, ev(1, sid=10)), rec(11, 1, ev(2, sid=10))       # one session
    c, d = rec(20, 1, ev(3, files=frozenset({5}))), rec(21, 1, ev(4, files=frozenset({5})))
    e, f = rec(30, 1, ev(5, sid=1)), rec(31, 1, ev(6, sid=1))         # init's session: no link
    families = S.lineage_families([a, b, c, d, e, f], S.pair_verdicts([a, b, c, d, e, f]))
    assert [(root, [r.pid for r in members]) for root, members in families] == [
        (10, [10, 11]), (20, [20, 21]), (None, [30, 31])]


def test_two_families_split_unless_asked_and_ppid_cycle_terminates():
    items = [rec(1100, 1, ev(1)), rec(1101, 1100, ev(1)), rec(1110, 1, ev(2)),
             rec(1111, 1110, ev(2))]
    assert shapes(items) == [(1100, S.SINGLE, [1100, 1101]), (1110, S.SINGLE, [1110, 1111])]
    (merged,) = S.group_siblings(items, split_families=False)
    assert (merged.family_root, merged.shape) == (None, S.INDEPENDENT)
    cycle = [rec(800, 801, ev(1)), rec(801, 800, ev(1))]
    assert shapes(cycle) == [(800, S.FORKED, [800, 801])]


def test_groups_sorted_largest_first_then_identity():
    items = [rec(1, 0, ev(1), build_id="bb"), rec(2, 0, ev(1), build_id="aa"),
             rec(3, 2, ev(1), build_id="aa")]
    assert [(g.identity, g.shape) for g in S.group_siblings(items)] == [
        ("aa", S.SINGLE), ("bb", S.SINGLE)]


def test_layout_clusters_and_labels_are_diagnostic():
    items = [rec(1, 0, layout=(1,)), rec(2, 0, layout=(2,)), rec(3, 0, layout=(1,))]
    assert S.layout_clusters(items) == [[1, 3], [2]]
    assert S.layout_labels(items) == {1: "L1", 3: "L1", 2: "L2"}


def test_describe_selection_and_verdict_row():
    whole = S.describe_selection([rec(2, 0, ev(1)), rec(1, 0, ev(1), build_id="zz")])
    assert (whole.identity_kind, whole.shape, [m.record.pid for m in whole.members]) == (
        "selection", S.FORKED, [1, 2])
    row = S.verdict_row(whole.pairs[0])
    assert row == {"a": 1, "b": 2, "relation": "same_exec", "decided_by": "E5+E2",
                   "evidence": {"E1": "same", "E2": "same", "E3": None, "E4": None, "E5": "same"}}


# --- interpreter identity (R7) -------------------------------------------------------------

@pytest.mark.parametrize("argv,expected", [
    (["python3", "/opt/app/server.py", "--port", "1"], "/opt/app/server.py"),
    (["python3", "-u", "-O", "worker.py"], "worker.py"),
    (["python3", "-m", "http.server", "8000"], "module:http.server"),
    (["python3", "-W", "ignore", "x.py"], "x.py"),
    (["python3", "-c", "print(1)"], "-c"),
    (["bash", "-c", "sleep 1"], "-c"),
    (["perl", "-e", "1"], "-c"),
    (["java", "-cp", "lib", "-jar", "app.jar"], "app.jar"),
    (["python3"], None),
    (["python3", "-i"], None),
    # per-interpreter grammar: python -E/-I/-d take no value, perl -p is a loop flag
    (["python3", "-E", "/srv/a.py"], "/srv/a.py"),
    (["python3", "-I", "/srv/a.py"], "/srv/a.py"),
    (["python3", "-d", "/srv/a.py"], "/srv/a.py"),
    (["python3", "-uc", "print(1)"], "-c"),
    (["python3", "-Wignore", "x.py"], "x.py"),
    (["python3", "-mhttp.server"], "module:http.server"),
    (["python3", "--", "x.py"], "x.py"),
    (["perl", "-p", "-e", "s/a/b/"], "-c"),
    (["perl", "-p", "/x.pl"], "/x.pl"),
    (["perl", "/x.pl"], "/x.pl"),
    (["perl", "-lane", "print"], "-c"),
    (["perl", "-i.bak", "/x.pl"], "/x.pl"),
    (["perl", "-I", "lib", "/x.pl"], "/x.pl"),
    (["perl", "-d:Trace", "/x.pl"], "/x.pl"),
    (["ruby", "-rjson", "-E", "UTF-8", "a.rb"], "a.rb"),
    (["node", "-r", "dotenv/config", "srv.js"], "srv.js"),
    (["node", "-p", "1"], "-c"),
    (["bash", "-lc", "sleep 1"], "-c"),
    (["bash", "+x", "-o", "pipefail", "s.sh"], "s.sh"),
    (["php", "-c", "/etc/php.ini", "a.php"], "a.php"),
    (["php", "-f", "a.php"], "a.php"),
    (["php", "-r", "echo 1;"], "-c"),
    (["java", "-jar", "app.jar"], "app.jar"),
    (["java", "-Xmx1g", "-Dk=v", "-cp", "lib", "com.Main"], "com.Main"),
])
def test_interpreter_script(argv, expected):
    assert S.interpreter_script(argv) == expected


def test_interpreter_script_takes_the_grammar_from_the_executable():
    argv = ["worker", "-E", "/srv/a.py"]  # argv[0] rewritten: the exe names the family
    assert S.interpreter_script(argv, "/usr/bin/python3.11") == "/srv/a.py"
    assert S.interpreter_script(["perl", "-p", "/x.pl"], "perl") == "/x.pl"
    assert S.interpreter_family("/usr/bin/python3.12") == "python"
    assert S.interpreter_family("dropbear") is None


@pytest.mark.parametrize("exe,comm,expected", [
    ("/usr/bin/python3.11", "python3", True), ("/usr/bin/bash", "bash", True),
    ("/usr/bin/node", "node", True), (None, "python3", True),
    ("/usr/sbin/dropbear", "dropbear", False), ("/usr/bin/pythonista", "x", False),
])
def test_is_interpreter(exe, comm, expected):
    assert S.is_interpreter(exe, comm) is expected


def test_identity_adds_the_script_for_interpreters_only():
    py_a = S.Record(1, 0, "python3", "/usr/bin/python3", "bb", script="/a.py")
    py_b = S.Record(2, 0, "python3", "/usr/bin/python3", "bb", script="/b.py")
    plain = S.Record(3, 0, "dropbear", "/usr/sbin/dropbear", "cc")
    assert S.identity(py_a) == ("build_id", "bb /a.py") != S.identity(py_b)
    assert S.identity(plain) == ("build_id", "cc")
    assert S.identity(S.Record(4, 0, "python3", "/usr/bin/python3", "bb")) == ("build_id", "bb")


def test_unrelated_scripts_do_not_pool_and_inline_code_stays_apart():
    recs = [S.Record(10, 1, "python3", "/usr/bin/python3", "bb", script="/a.py"),
            S.Record(11, 1, "python3", "/usr/bin/python3", "bb", script="/b.py"),
            S.Record(12, 1, "python3", "/usr/bin/python3", "bb", script="/b.py"),
            S.Record(13, 1, "python3", "/usr/bin/python3", "bb", script="-c"),
            S.Record(14, 1, "python3", "/usr/bin/python3", "bb", script="-c")]
    groups = S.group_siblings(recs)
    pids = sorted(sorted(m.record.pid for m in g.members) for g in groups)
    assert pids == [[10], [11, 12], [13], [14]]
