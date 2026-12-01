"""Userspace WireGuard capture case (item 17, ``--wireguard-go`` / ``--wireguard-go-only``).

Static wiring checks of ``tools/vol3_capture/secrets_stage.sh`` plus stubbed runs of the
item's pure shell helpers (sidecar record assembly, Wireshark key log). Nothing here starts
wireguard-go, a netns or tcpdump.
"""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest

CAPTURE_DIR = Path(__file__).resolve().parents[1] / "tools" / "vol3_capture"
STAGE_PATH = CAPTURE_DIR / "secrets_stage.sh"
STAGE = STAGE_PATH.read_text()
OTHER_ITEMS = ("install_packages\n", "item_wireguard_start", "item_wireguard_finish", "item_ssh",
               "item_luks2", "item_traffic_lo", "item_btf", "item_siblings", "item_gocryptfs")
BUILDINFO = (
    "/out/wireguard-go: go1.25.14\n"
    "\tpath\tgolang.zx2c4.com/wireguard\n"
    "\tbuild\tvcs.revision=f333402bd9cbe0f3eeb02507bd14e23d7d639280\n"
)


def _function(name: str) -> str:
    start = STAGE.index(f"\n{name}() {{") + 1
    return STAGE[start:STAGE.index("\n}\n", start) + 2]


def _main() -> str:
    return STAGE[STAGE.index("\nmain() {"):]


def _bash(script: str) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=True)


def test_stage_syntax():
    subprocess.run(["bash", "-n", str(STAGE_PATH)], check=True)


def test_flags_are_off_by_default_and_documented():
    assert "\nWGGO=0\nWGGO_ONLY=0\n" in STAGE
    assert "--wireguard-go) WGGO=1; shift ;;" in STAGE
    assert "--wireguard-go-only) WGGO=1; WGGO_ONLY=1; shift ;;" in STAGE
    end = int(re.search(r"sed -n '2,(\d+)p'", STAGE).group(1))
    head = "\n".join(STAGE.splitlines()[1:end])
    for text in ("17 (opt-in, --wireguard-go / --wireguard-go-only)",
                 "[--wireguard-go | --wireguard-go-only]", "--wireguard-go       also plant item 17",
                 "--wireguard-go-only  plant ONLY item 17", "wg_lone_host,traffic,wireguard_go"):
        assert text in head, text


def test_help_range_ends_where_it_did_before_item_17():
    end = int(re.search(r"sed -n '2,(\d+)p'", STAGE).group(1))
    lines = STAGE.splitlines()
    assert lines[end - 1] == "#" and lines[end].startswith("# Idempotent:")


def test_only_mode_returns_before_every_other_item():
    main = _main()
    gate = "    if (( WGGO_ONLY )); then main_wireguard_go_only; return 0; fi\n"
    assert main.count(gate) == 1
    assert main.index(gate) < main.index("run_item packages install_packages")


def test_only_mode_runs_item_17_and_nothing_else():
    body = _function("main_wireguard_go_only")
    calls = [line.strip() for line in body.splitlines()[1:-1]]
    assert calls == [
        "run_item packages install_packages_wggo",
        "run_item wireguard_go item_wireguard_go_start",
        "run_item btf item_kernel_identity",
        "run_item wireguard_go item_wireguard_go_finish",
        "global_ground_truth",
        "finalize",
    ]
    assert "load_modules" not in body
    for other in OTHER_ITEMS:
        assert other not in body, other


def test_combined_mode_wraps_kernel_wireguard():
    main = _main()
    start = "    if (( WGGO )); then run_item wireguard_go item_wireguard_go_start; fi\n"
    finish = "    if (( WGGO )); then run_item wireguard_go item_wireguard_go_finish; fi\n"
    assert main.count(start) == 1 and main.count(finish) == 1
    assert main.index("run_item wireguard item_wireguard_start") < main.index(start)
    assert main.index(start) < main.index("run_item luks2 item_luks2")
    assert main.index(finish) < main.index("run_item wireguard item_wireguard_finish")


def test_kernel_identity_is_shared_with_item_btf():
    assert _function("item_btf").splitlines()[1].strip() == "item_kernel_identity"
    ident = _function("item_kernel_identity")
    assert "paging_probe.py" in ident and "pahole" not in ident


def test_wg_dumps_keep_userspace_interfaces_out_of_kernel_records():
    assert """wg show all dump | awk -F'\\t' '$1=="wg0"' > "${ART}/wg_dump_${ns}.txt\"""" in STAGE
    assert ("""wg show all dump | awk -F'\\t' -v i="${WG_LONE_IF}" '$1==i' """
            """> "${ART}/wg_dump_${WG_LONE_IF}.txt\"""") in STAGE


def test_interface_and_netns_names_are_unique_and_short():
    names = re.findall(r"^WGGO_(?:NS|IF)_[AB]=(\S+)$", STAGE, re.M)
    assert names == ["gtgoA", "gtgoB", "wggoA", "wggoB"]
    assert all(len(n) <= 15 for n in names + ["gtgvA", "gtgvB"])
    for kernel_name in ("gtwgA", "gtwgB", "gtvethA", "wg0"):
        assert kernel_name not in names


def test_staged_binary_is_preferred_and_installed_as_wireguard_go():
    body = _function("wggo_binary")
    assert body.index('"${HERE}/bin/wireguard-go"') < body.index("command -v wireguard-go")
    assert "\nWGGO_INSTALLED=/usr/local/sbin/wireguard-go " in STAGE
    assert 'install -m 0755 "${bin}" "${WGGO_INSTALLED}"' in _function("item_wireguard_go_start")


def test_daemon_runs_in_the_foreground_so_the_pid_is_the_daemon():
    body = _function("wggo_up")
    assert '"${WGGO_INSTALLED}" -f "$2"' in body and "ip netns exec" in body


def test_capture_starts_after_the_tunnel_and_before_the_first_ping():
    body = _function("item_wireguard_go_start")
    capture = body.index("traffic_start wggo_gtgvA")
    assert body.index("wggo_configure") < capture < body.index("ping -i 1 10.202.0.2")
    assert "if (( TRAFFIC )); then" in body[:capture]
    assert "gt gap" in body[capture:body.index("ping -i 1")]


def test_no_dead_peer_is_configured():
    block = STAGE[STAGE.index("# Item 17 (opt-in"):STAGE.index("# Item 4b: WireGuard lone host")]
    assert "192.0.2.1" not in block and "wggoC" not in block
    assert "for k in A B; do" in _function("wggo_keys")


def _record(tmp_path: Path, buildinfo: str | None) -> dict:
    art, state = tmp_path / "art", tmp_path / "state"
    art.mkdir()
    state.mkdir()
    (art / "wireguard-go.sha256").write_text("ab" * 32 + "  /usr/local/sbin/wireguard-go\n")
    if buildinfo is not None:
        (art / "wireguard-go.buildinfo").write_text(buildinfo)
    (art / "wggo_show_all_dump.txt").write_text(
        "wggoA\tPRIV\tPUB\t51820\toff\nwggoA\tPEER\tPSK\t10.198.0.2:51820\t10.202.0.2/32\t1\t2\t3\t5\n"
        "wggoB\tPRIV2\tPUB2\t51820\toff\n")
    (state / "wggo_gtgoA.pid").write_text("4242\n")
    out = tmp_path / "extra.json"
    script = f"""
set -euo pipefail
ART='{art}'; STATE='{state}'; FRAGS=x
gt() {{ printf '%s' "$5" > '{out}'; cp "$4" '{tmp_path}/dump.txt'; }}
stat() {{ echo 4026532000; }}
{_function("wggo_buildinfo_field")}
{_function("wggo_record")}
wggo_record gtgoA wggoA "initiator (pings wggoB)" true 1700000000
"""
    _bash(script)
    assert (tmp_path / "dump.txt").read_text().splitlines()[0].startswith("wggoA\t")
    assert all(line.startswith("wggoA\t") for line in (tmp_path / "dump.txt").read_text().splitlines())
    return json.loads(out.read_text())


def test_record_is_valid_json_with_build_identity(tmp_path):
    rec = _record(tmp_path, BUILDINFO)
    assert rec["implementation"] == "wireguard-go" and rec["pid"] == 4242
    assert rec["wireguard_go_commit"] == "f333402bd9cbe0f3eeb02507bd14e23d7d639280"
    assert rec["go_version"] == "go1.25.14" and rec["binary_sha256"] == "ab" * 32
    assert rec["netns_inum"] == 4026532000 and rec["rekey_observed"] is True
    assert rec["first_handshake_unix"] == 1700000000
    assert rec["session_keys"] == "unavailable-without-instrumentation"


def test_record_without_buildinfo_uses_null(tmp_path):
    rec = _record(tmp_path, None)
    assert rec["wireguard_go_commit"] is None and rec["go_version"] is None


@pytest.mark.parametrize("side", ["A", "B"])
def test_wireshark_keylog_has_both_directions(tmp_path, side):
    state, art = tmp_path / "state", tmp_path / "art"
    state.mkdir()
    art.mkdir()
    for name, value in {"wggoA.key": "PA", "wggoB.key": "PB", "wggoA.pub": "QA",
                        "wggoB.pub": "QB", "wggo.psk": "S"}.items():
        (state / name).write_text(value + "\n")
    _bash(f"set -euo pipefail; ART='{art}'; STATE='{state}'\n{_function('wggo_wireshark_keylog')}\n"
          "wggo_wireshark_keylog")
    keylog = art / "wireguard_go.wireshark.keylog"
    other = "B" if side == "A" else "A"
    block = (f"LOCAL_STATIC_PRIVATE_KEY = P{side}\nREMOTE_STATIC_PUBLIC_KEY = Q{other}\n"
             "PRESHARED_KEY = S\n")
    assert block in keylog.read_text()
    assert keylog.stat().st_mode & 0o077 == 0
