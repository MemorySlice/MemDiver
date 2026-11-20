"""Static wiring checks of the opt-in traffic capture (item 16, ``--capture-traffic``).

The pcaps are a demonstration only; these tests pin that the flag is off by default,
that each tcpdump starts before the sessions it records, and that ``stop`` keeps stdout
clean (the capture rig pipes a tar of the directory through the same SSH stdout).
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

CAPTURE_DIR = Path(__file__).resolve().parents[1] / "tools" / "vol3_capture"
STAGE = (CAPTURE_DIR / "secrets_stage.sh").read_text()
HELPER = CAPTURE_DIR / "traffic_capture.sh"


def _function(name: str) -> str:
    start = STAGE.index(f"\n{name}() {{") + 1
    return STAGE[start:STAGE.index("\n}\n", start) + 2]


def _main() -> str:
    return STAGE[STAGE.index("\nmain() {"):]


def test_helper_syntax():
    subprocess.run(["bash", "-n", str(HELPER)], check=True)


def test_flag_is_off_by_default_and_documented():
    assert "\nTRAFFIC=0\n" in STAGE and "--capture-traffic) TRAFFIC=1; shift ;;" in STAGE
    end = int(re.search(r"sed -n '2,(\d+)p'", STAGE).group(1))
    head = "\n".join(STAGE.splitlines()[1:end])
    assert "[--capture-traffic]" in head and "--capture-traffic    also start item 16" in head


def test_lo_capture_runs_only_under_flag_and_before_every_session():
    line = "    if (( TRAFFIC )); then run_item traffic item_traffic_lo; fi\n"
    main = _main()
    assert main.count(line) == 1
    assert main.index(line) < main.index("run_item wireguard item_wireguard_start")
    assert main.index(line) < main.index("run_item ssh item_ssh")


def test_lo_filter_covers_every_ssh_port():
    body = _function("item_traffic_lo")
    for port in ("22", "2022", "${SSH_TIER_A_PORT}", "${SIB_DROPBEAR_PORT}", "${SIB_SSHD_PORT}"):
        assert f"tcp port {port}" in body or f'tcp port "{port}"' in body, port


def test_wg_capture_starts_after_topology_and_before_the_first_ping():
    body = _function("item_wireguard_start")
    capture = body.index("traffic_start wg_gtvethA")
    assert body.index("wg_topology") < capture < body.index("start_detached")
    assert "if (( TRAFFIC )); then" in body[:capture]
    assert "gt gap" in body[capture:body.index("start_detached")]


@pytest.mark.skipif(shutil.which("sha256sum") is None, reason="needs coreutils sha256sum")
def test_stop_writes_nothing_to_stdout(tmp_path):
    (tmp_path / "x.pcap").write_bytes(b"\xd4\xc3\xb2\xa1")
    (tmp_path / "x.tcpdump.log").write_text("1 packet captured\n")
    (tmp_path / "x.pid").write_text(str(2 ** 22 + 1))  # no such process
    out = subprocess.run(["bash", str(HELPER), "stop", str(tmp_path)], check=True,
                         capture_output=True, env={**os.environ, "LC_ALL": "C"})
    assert out.stdout == b""
    assert (tmp_path / "SHA256SUMS").read_text().endswith("x.pcap\n")
    assert not (tmp_path / "x.pid").exists()
    assert "1 packet captured" in (tmp_path / "stopped.tsv").read_text()


def test_stop_without_pcaps_fails_without_reading_stdin(tmp_path):
    out = subprocess.run(["bash", str(HELPER), "stop", str(tmp_path)], input=b"",
                         capture_output=True, timeout=10)
    assert out.returncode != 0 and out.stdout == b""
