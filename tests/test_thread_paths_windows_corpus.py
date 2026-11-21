"""Thread-rooted paths on real Windows minidump ``.msl`` sessions (optional, private corpus).

Keyed on ``MEMDIVER_WINDOWS_DUMPS`` (a directory of minidump-imported ``.msl`` sessions of one
program build) and ``MEMDIVER_WINDOWS_KEY_VAS`` (default ``<dir>/key_vas.json``: per file stem,
``[{"Kind": "key", "Direction", "Address", "Length"}]``, used for scoring only). Sessions whose
keys have the same length form one set; in every set of at least three, the thread stage alone
(``learn_thread_paths_from_indexed`` over the heap-bounded members, as the Windows precedence
runs it) learns frame-anchored paths on every pair and each path re-resolves, over every thread
of the held-out session, to that session's key and to nothing else. Never prints key bytes.
"""

from __future__ import annotations

import itertools
import json
import os
from contextlib import ExitStack
from pathlib import Path

import pytest

from memdiver.engine import pointer_paths as pp
from memdiver.engine import thread_paths as tp

ROOT = Path(os.environ.get("MEMDIVER_WINDOWS_DUMPS", "") or "/nonexistent")
KEY_VAS = Path(os.environ.get("MEMDIVER_WINDOWS_KEY_VAS", "") or ROOT / "key_vas.json")

pytestmark = pytest.mark.skipif(not (ROOT.is_dir() and KEY_VAS.is_file()),
                                reason="MEMDIVER_WINDOWS_DUMPS (+ key_vas.json) not set")


def _sets():
    entries = json.loads(KEY_VAS.read_text())
    by_length = {}
    for stem in sorted(entries):
        keys = [e for e in entries[stem] if e["Kind"] == "key"]
        if keys and (ROOT / f"{stem}.msl").is_file():
            by_length.setdefault(int(keys[0]["Length"]), []).append(stem)
    return [stems for stems in by_length.values() if len(stems) >= 3]


def _keys(source, stem, entries):
    from memdiver.heap.memory import VaMemory

    memory = VaMemory(source)
    return {e["Direction"]: memory.read(int(e["Address"], 16), int(e["Length"]))
            for e in entries[stem] if e["Kind"] == "key"}


@pytest.mark.parametrize("stems", _sets() if ROOT.is_dir() and KEY_VAS.is_file() else [],
                         ids=lambda s: "set-of-%d" % len(s))
def test_learned_on_two_sessions_the_frame_path_reaches_the_third(stems):
    from memdiver.core.dump_source import open_dump

    entries = json.loads(KEY_VAS.read_text())
    with ExitStack() as stack:
        sources = [stack.enter_context(open_dump(ROOT / f"{s}.msl")) for s in stems]
        bounded = pp.windows_bounded_members(sources)
        assert bounded is not None and all(b.threads for b in bounded)
        keys = [_keys(src, stem, entries) for src, stem in zip(sources, stems)]
        for held in range(len(stems)):
            learners = [i for i in range(len(stems)) if i != held][:2]
            for direction in sorted(keys[held]):
                learned = tp.learn_thread_paths_from_indexed(
                    [bounded[i] for i in learners], [keys[i][direction] for i in learners])
                assert learned.root_kind == pp.ROOT_THREAD, learned.reason
                found = tp.resolved_candidates(bounded[held].member, bounded[held].threads,
                                               learned.paths[0])
                exact = set(found.values()) == {keys[held][direction]}   # no key bytes shown
                assert exact, "%d resolution(s), the key not the only one" % len(found)


def test_every_pair_of_a_set_learns_the_same_best_frame_path():
    from memdiver.core.dump_source import open_dump

    entries = json.loads(KEY_VAS.read_text())
    for stems in _sets():
        with ExitStack() as stack:
            sources = [stack.enter_context(open_dump(ROOT / f"{s}.msl")) for s in stems]
            bounded = pp.windows_bounded_members(sources)
            keys = [_keys(src, stem, entries) for src, stem in zip(sources, stems)]
            direction = sorted(keys[0])[0]
            best = {tp.learn_thread_paths_from_indexed(
                        [bounded[i] for i in pair],
                        [keys[i][direction] for i in pair]).paths[0].describe()
                    for pair in itertools.combinations(range(len(stems)), 2)}
            assert len(best) == 1
