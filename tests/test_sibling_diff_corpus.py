"""Real-data gate of ``analysis.sibling_diff`` (plan R3) on captures v2b and v2c.

``MEMDIVER_SECRETS_CORPUS`` = the acquired-secrets capture dir (unset -> skipped). The
sidecar ``<stem>.secrets.json`` ``siblings[].frames`` (ground-truth key VAs) is used ONLY
to score the ranks; ``lineage_cases`` L1 (two separate execs under ``setarch -R``) checks
the regime decision.

Measured 2026-11-13 (defaults: frames=private, propagate, entropy over all members):
OpenSSH (mixed -> module_relative) ranks enc_s2c 2, enc_c2s 6, mac_s2c 7, mac_c2s 8 in
every session; gocryptfs (3 planted daemons, independent -> module_relative) master key 5;
dropbear (forked) mac_s2c 4, mac_c2s 5. Every shape aligns module_relative (user decision
R3; under ``align_by=virtual_address`` dropbear ranks 6 / 12). v2c L1 reports reason
``separate_exec_identical_layout``.
"""

import json
import os
from pathlib import Path

import pytest

from memdiver.app.tools_sibling_diff import sibling_diff_result

_CORPUS = os.environ.get("MEMDIVER_SECRETS_CORPUS", "")
CAPTURE_DIR = Path(_CORPUS) if _CORPUS else Path("/nonexistent")
V2B = "ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic"
V2C = "ubuntu-24.04-secrets-x86-la57-v2c_6.8.0-136-generic"
TOP = 10


def _present(stem):
    return all((CAPTURE_DIR / f"{stem}{ext}").is_file()
               for ext in (".lime", ".isf.json", ".secrets.json"))


pytestmark = pytest.mark.skipif(not (_present(V2B) and _present(V2C)),
                                reason="set MEMDIVER_SECRETS_CORPUS to the v2b/v2c captures")


def _run(stem, case_dir, **kwargs):
    return sibling_diff_result(str(CAPTURE_DIR / f"{stem}.lime"),
                               str(CAPTURE_DIR / f"{stem}.isf.json"),
                               case_dir=str(case_dir), **kwargs).payload


def _truth(stem):
    rows = json.loads((CAPTURE_DIR / f"{stem}.secrets.json").read_text())["siblings"]
    return {r["pid"]: r for r in rows}


def _best_ranks(payload, truth):
    """``{(pid, secret): best rank}`` of the candidates overlapping a GT key (32 bytes)."""
    best = {}
    for row in payload["candidates"]:
        for m in row["members"]:
            for frame in truth.get(m["pid"], {}).get("frames", []) if m["va"] else ():
                va = int(frame["va"], 16)
                if m["va"] < va + 32 and va < m["va"] + row["length"]:
                    key = (m["pid"], frame["secret"])
                    best[key] = min(best.get(key, row["rank"]), row["rank"])
    return best


@pytest.fixture(scope="module")
def case(tmp_path_factory):
    return tmp_path_factory.mktemp("sibling_diff_case")


def test_openssh_mixed_ranks_every_session_key_in_the_top_ten(case):
    out = _run(V2B, case, comm="sshd")
    assert out["group"]["shape"] == "mixed"
    assert out["regime"]["regime"] == "module_relative"
    sessions = [11794, 11848, 11892, 11948]
    assert [m["pid"] for m in out["members"]] == sessions
    ranks = _best_ranks(out, _truth(V2B))
    for pid in sessions:
        for secret in ("enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c"):
            assert ranks.get((pid, secret), 99) <= TOP, (pid, secret, ranks)
    assert out["alignment"]["propagation"]["pairs"] > 0
    assert any(r.get("propagation") for r in out["candidates"][:TOP])


def test_gocryptfs_independent_ranks_the_master_key(case):
    out = _run(V2B, case, pids=[11970, 12011, 12056])
    assert (out["group"]["shape"], out["regime"]["regime"]) == ("independent",
                                                               "module_relative")
    ranks = _best_ranks(out, _truth(V2B))
    for pid in (11970, 12011, 12056):
        assert ranks.get((pid, "master_key"), 99) <= TOP, ranks


def test_dropbear_forked_defaults_to_module_relative(case):
    out = _run(V2B, case, comm="dropbear")
    assert (out["group"]["shape"], out["regime"]["regime"]) == ("forked", "module_relative")
    ranks = _best_ranks(out, _truth(V2B))
    for member in out["members"]:
        assert ranks.get((member["pid"], "mac_s2c"), 99) <= 4, ranks
        assert ranks.get((member["pid"], "mac_c2s"), 99) <= 5, ranks
    assert set(out["taxonomy_counts"]) == {"session_secret_candidate"}


def test_v2c_lineage_l1_aslr_off_independent_is_not_va(case):
    out = _run(V2C, case, pids=[12109, 12110])
    assert out["group"]["shape"] == "independent"
    regime = out["regime"]
    assert regime["layouts_differ"] is False
    assert (regime["regime"], regime["reason"]) == ("module_relative",
                                                    "separate_exec_identical_layout")
