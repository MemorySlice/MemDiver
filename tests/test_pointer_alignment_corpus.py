"""Real-data run of ``engine.pointer_alignment`` on capture v2b (R2 step 1).

``MEMDIVER_SECRETS_CORPUS`` = absolute path of the acquired-secrets capture dir
(unset -> skipped). Stem ``ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic``;
ground truth is the sidecar's ``siblings[]`` (``frames[].va`` of every 32-byte
session key occurrence).

The four OpenSSH sessions hold their keys at different heap offsets (two layout
families), so VA / module-relative consensus cannot pair them. Asserted:

* at the default depth (4), every key kind (enc/mac x c2s/s2c) lies in a
  paired object whose member VAs put the key at ONE offset in all 4 sessions --
  i.e. the object pairs exactly the sessions' own key copies;
* at depth 5 the second (OpenSSL cipher-context) copy of each enc key pairs too;
* dropbear (keys at one VA in all sessions) runs without error and its MAC keys
  pair as well.

With ``-s`` it prints the report, the per-copy table and the runtime.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from memdiver.core.image.context import file_sha256
from memdiver.core.image.sources import Vol3LayerSource
from memdiver.core.image.view_descriptor import ProfileRef, ViewDescriptor, ViewKind
from memdiver.engine.pointer_alignment import (member_from_source, module_slot_runs,
                                               propagate)

_CORPUS = os.environ.get("MEMDIVER_SECRETS_CORPUS", "")
CAPTURE_DIR = Path(_CORPUS) if _CORPUS else Path("/nonexistent")
STEM = "ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic"
SECRET_LEN = 32
OPENSSH = [11794, 11892, 11848, 11948]
DROPBEAR = [11642, 11653, 11664, 11675]
KINDS = ("enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c")

pytestmark = pytest.mark.skipif(
    not all((CAPTURE_DIR / f"{STEM}{ext}").is_file()
            for ext in (".lime", ".isf.json", ".secrets.json")),
    reason="set MEMDIVER_SECRETS_CORPUS to the capture v2b directory")


@pytest.fixture(scope="module")
def truth():
    records = json.loads((CAPTURE_DIR / f"{STEM}.secrets.json").read_text())["siblings"]
    return {r["pid"]: r for r in records}


@pytest.fixture(scope="module")
def members(tmp_path_factory):
    lime, isf = CAPTURE_DIR / f"{STEM}.lime", CAPTURE_DIR / f"{STEM}.isf.json"
    sha = file_sha256(lime)
    profile = ProfileRef(str(isf), sha256=file_sha256(isf), origin="explicit")
    out = tmp_path_factory.mktemp("views")
    sources, built = [], {}
    for pid in OPENSSH + DROPBEAR:
        desc = ViewDescriptor(str(lime), sha, ViewKind.PROCESS, pid=pid, profile=profile)
        src = Vol3LayerSource(desc.write(out / f"{pid}.mdview"))
        src.open()
        sources.append(src)
        built[pid] = member_from_source(src)
    yield built
    for src in sources:
        src.close()


def _key_vas(truth, pids, kind):
    return [sorted(int(f["va"], 16) for f in truth[pid]["frames"] if f["secret"] == kind)
            for pid in pids]


def _pairing_of(obj, per_member_keys):
    """The key offset inside *obj* shared by all members, else ``None``."""
    offsets = [{k - va for k in keys if va <= k and k + SECRET_LEN <= va + obj.length}
               for va, keys in zip(obj.member_vas, per_member_keys)]
    common = set.intersection(*offsets)
    return min(common) if common else None


def _copies(result, truth, pids, kind):
    """``(copy_index, depth, path, key_offset)`` for every paired copy of *kind*."""
    keys = _key_vas(truth, pids, kind)
    rows = []
    for obj in result.objects:
        off = _pairing_of(obj, keys)
        if off is not None:
            copy = keys[0].index(obj.member_vas[0] + off)
            rows.append((copy, obj.depth, obj.path, off))
    return sorted(rows)


def _run(members, pids, **kw):
    group = [members[pid] for pid in pids]
    t0 = time.perf_counter()
    result = propagate(group, module_slot_runs(group), **kw)
    print(f"\n{pids} {kw or 'defaults'}: {time.perf_counter() - t0:.2f}s "
          f"report={json.dumps(result.report)}")
    return result


def test_openssh_session_keys_pair_by_pointer_propagation(members, truth):
    result = _run(members, OPENSSH)
    deep = _run(members, OPENSSH, max_depth=5)
    for kind in KINDS:
        rows, deep_rows = _copies(result, truth, OPENSSH, kind), _copies(deep, truth, OPENSSH, kind)
        print(f"{kind}: depth4={rows}\n{'':9}depth5={deep_rows}")
        assert rows and all(depth <= 4 for _, depth, _, _ in rows), kind
        n_copies = len(_key_vas(truth, OPENSSH, kind)[0])
        assert {copy for copy, *_ in deep_rows} == set(range(n_copies)), kind
    assert result.report["conflicts"] == 0
    assert not result.report["caps_hit"].get("pairs")


def test_dropbear_sessions_propagate_without_error(members, truth):
    result = _run(members, DROPBEAR)
    assert result.report["pairs"] > 0
    for kind in ("mac_c2s", "mac_s2c"):
        rows = _copies(result, truth, DROPBEAR, kind)
        print(f"{kind}: {rows}")
        assert rows, kind
