"""WireGuard "lone host" capture case (item 4b): peer OUTSIDE the VM.

Guest side: ``tools/vol3_capture/secrets_stage.sh`` sets up ``gtwgL`` only when the host
dropped ``wg_lone_host.peer`` into ``--state`` (no flag). Host side:
``tools/vol3_capture/wg_lone_host_peer.sh`` (runner detection, peer file, key registration).
Static wiring checks plus stubbed runs of the shell functions; Docker is never started here.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

CAPTURE_DIR = Path(__file__).resolve().parents[1] / "tools" / "vol3_capture"
STAGE_PATH = CAPTURE_DIR / "secrets_stage.sh"
HELPER_PATH = CAPTURE_DIR / "wg_lone_host_peer.sh"
STAGE = STAGE_PATH.read_text()
HELPER = HELPER_PATH.read_text()
PUB = "IhUPFtD2tOEke4cbM3zhK0DxSuPYSzX5nP9ku6b9XHk="
LONE_ITEMS = ("item_wg_lone_host_start", "item_wg_lone_host_mark", "item_wg_lone_host_finish")


def _function(text: str, name: str) -> str:
    start = text.index(f"\n{name}() {{") + 1
    end = text.index("\n}\n", start)
    return text[start:end + 2]


def _item_4b_block() -> str:
    return STAGE[STAGE.index("# Item 4b: WireGuard lone host"):STAGE.index("# Item 5: fscrypt")]


def _bash(script: str, **kw) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, **kw)


def _read_peer(peer_file: Path) -> subprocess.CompletedProcess:
    """Run the stage's own wg_lone_read_peer on PEER_FILE; print the parsed WGL_* values."""
    script = f"""
set -euo pipefail
log() {{ echo "LOG $*" >&2; }}
{_item_4b_block()}
wg_lone_read_peer '{peer_file}'
printf '%s\\n' "$WGL_PEER_PUB" "$WGL_ENDPOINT" "$WGL_GUEST_ADDRESS" "$WGL_PEER_ADDRESS" \
    "$WGL_LISTEN_PORT" "$WGL_RUNNER"
"""
    return _bash(script)


@pytest.mark.parametrize("path", [STAGE_PATH, HELPER_PATH])
def test_scripts_syntax(path):
    subprocess.run(["bash", "-n", str(path)], check=True)


def test_help_documents_item_and_skip_name():
    end = int(re.search(r"sed -n '2,(\d+)p'", STAGE).group(1))
    head = "\n".join(STAGE.splitlines()[1:end])
    assert "4b (automatic, no flag) WireGuard lone host" in head
    assert "wg_lone_host" in head.split("--skip LIST", 1)[1]


def test_no_new_flag_trigger_is_the_peer_file():
    assert "--wg-lone-host" not in STAGE.split("while (( $# > 0 ))", 1)[1].split("done", 1)[0]
    assert 'WG_LONE_PEER_FILE="${STATE}/wg_lone_host.peer"' in STAGE
    assert 'if [[ -s "${WG_LONE_PEER_FILE}" ]]; then WG_LONE=1; fi' in STAGE
    # Decided after the sudo re-exec: STATE is root-only.
    assert STAGE.index("WG_LONE=0") > STAGE.index("exec sudo -n bash")


@pytest.mark.parametrize("present,expected", [(False, "0"), (True, "1")])
def test_trigger_follows_peer_file(tmp_path, present, expected):
    if present:
        (tmp_path / "wg_lone_host.peer").write_text(f"PEER_PUBLIC_KEY={PUB}\n")
    start = STAGE.index('WG_LONE_PEER_FILE="${STATE}')
    snippet = STAGE[start:STAGE.index("\n", STAGE.index("then WG_LONE=1; fi", start))]
    out = _bash(f"set -euo pipefail\nSTATE='{tmp_path}'\n{snippet}\necho $WG_LONE")
    assert out.returncode == 0 and out.stdout.strip() == expected


def test_items_dispatched_only_under_trigger_around_wireguard():
    main = STAGE[STAGE.index("\nmain() {"):]
    lines = {fn: f"    if (( WG_LONE )); then run_item wg_lone_host {fn}; fi\n" for fn in LONE_ITEMS}
    for fn, line in lines.items():
        assert main.count(line) == 1 and len(re.findall(rf"\b{fn}\b", main)) == 1
    assert main.index("run_item wireguard item_wireguard_start") < main.index(lines[LONE_ITEMS[0]])
    assert main.index(lines[LONE_ITEMS[0]]) < main.index("run_item luks2 item_luks2")
    assert main.index(lines[LONE_ITEMS[1]]) < main.index("run_item wireguard item_wireguard_finish")
    assert main.index("run_item wireguard item_wireguard_finish") < main.index(lines[LONE_ITEMS[2]])


def test_item_4b_leaves_the_netns_pair_alone():
    block = _item_4b_block()
    assert "WG_A" not in block and "WG_B" not in block and "ip netns" not in block
    assert "gtwgL" not in _function(STAGE, "wg_topology")
    assert "gtwgL" not in _function(STAGE, "item_wireguard_finish")


def test_finish_records_ground_truth():
    body = _function(STAGE, "item_wg_lone_host_finish")
    assert 'gt wg "${FRAGS}" root "${ART}/wg_dump_${WG_LONE_IF}.txt"' in body
    assert "lone host; peer outside the VM" in body
    assert '\\"rekey_observed\\": ${rekeyed}' in body
    assert "gt key \"${FRAGS}\" wireguard.L.private wireguard-x25519-private" in body
    assert 'gt gap "${FRAGS}" wg_lone_host' in body


def test_start_publishes_guest_key_and_pings():
    body = _function(STAGE, "item_wg_lone_host_start")
    assert 'wg pubkey < "${STATE}/wgL.key" > "${STATE}/wgL.pub"' in body
    assert "persistent-keepalive 5" in body
    assert 'start_detached "${STATE}/wg_ping_L.pid" ping -i 1 "${WGL_PEER_ADDRESS}"' in body


def test_read_peer_parses_and_keeps_trailing_equals(tmp_path):
    peer = tmp_path / "p"
    peer.write_text(f"# comment=ignored\nRUNNER=docker\nPEER_PUBLIC_KEY={PUB}\n"
                    "PEER_ENDPOINT=10.0.2.2:54243\nGUEST_ADDRESS=10.201.0.1/24\n"
                    "PEER_ADDRESS=10.201.0.2\nGUEST_LISTEN_PORT=51821\nUNKNOWN=x\nnoequals\n")
    out = _read_peer(peer)
    assert out.returncode == 0, out.stderr
    assert out.stdout.split() == [PUB, "10.0.2.2:54243", "10.201.0.1/24", "10.201.0.2",
                                  "51821", "docker"]


def test_read_peer_defaults_and_unterminated_last_line(tmp_path):
    peer = tmp_path / "p"
    peer.write_text(f"PEER_ENDPOINT=10.0.2.2:1\nPEER_PUBLIC_KEY={PUB}")
    out = _read_peer(peer)
    assert out.returncode == 0, out.stderr
    assert out.stdout.split() == [PUB, "10.0.2.2:1", "10.201.0.1/24", "10.201.0.2",
                                  "51821", "unknown"]


@pytest.mark.parametrize("bad", [
    "PEER_PUBLIC_KEY=notakey\nPEER_ENDPOINT=10.0.2.2:1\n",
    f"PEER_PUBLIC_KEY={PUB[:-1]}\nPEER_ENDPOINT=10.0.2.2:1\n",
    f"PEER_PUBLIC_KEY={PUB}\n",
    f"PEER_PUBLIC_KEY={PUB}\nPEER_ENDPOINT=$(reboot):1\n",
    f"PEER_PUBLIC_KEY={PUB}\nPEER_ENDPOINT=10.0.2.2:1\nGUEST_ADDRESS=10.201.0.1\n",
    f"PEER_PUBLIC_KEY={PUB}\nPEER_ENDPOINT=10.0.2.2:1\nGUEST_LISTEN_PORT=51821;x\n",
])
def test_read_peer_rejects_malformed(tmp_path, bad):
    peer = tmp_path / "p"
    peer.write_text(bad)
    out = _read_peer(peer)
    assert out.returncode != 0 and "lone host: bad" in out.stderr


def test_read_peer_sanitises_runner(tmp_path):
    peer = tmp_path / "p"
    peer.write_text(f'PEER_PUBLIC_KEY={PUB}\nPEER_ENDPOINT=10.0.2.2:1\nRUNNER=a"b\n')
    assert _read_peer(peer).stdout.split()[-1] == "unknown"


# --------------------------------------------------------------------------
# Host helper
# --------------------------------------------------------------------------

def _helper(script: str, **kw) -> subprocess.CompletedProcess:
    return _bash(f"set -euo pipefail\nsource '{HELPER_PATH}'\n{script}", **kw)


def test_helper_sourcing_runs_nothing():
    out = _helper("echo sourced")
    assert out.returncode == 0 and out.stdout == "sourced\n" and out.stderr == ""


def test_helper_peer_file_round_trips_through_stage_parser(tmp_path):
    out = _helper(f"write_peer_file '{tmp_path}' docker '{PUB}' 54243")
    assert out.returncode == 0, out.stderr
    parsed = _read_peer(tmp_path / "wg_lone_host.peer")
    assert parsed.returncode == 0, parsed.stderr
    assert parsed.stdout.split() == [PUB, "10.0.2.2:54243", "10.201.0.1/24", "10.201.0.2",
                                     "51821", "docker"]


def test_helper_endpoint_override(tmp_path):
    out = _helper(f"write_peer_file '{tmp_path}' docker '{PUB}' 7",
                  env={"PATH": "/usr/bin:/bin", "WG_LONE_HOST_ENDPOINT_IP": "192.168.65.254"})
    assert out.returncode == 0, out.stderr
    assert "PEER_ENDPOINT=192.168.65.254:7\n" in (tmp_path / "wg_lone_host.peer").read_text()


def test_helper_env_get_keeps_trailing_equals(tmp_path):
    env = tmp_path / "runner.env"
    env.write_text(f"RUNNER=docker\nPEER_PUBLIC_KEY={PUB}\n")
    out = _helper(f"env_get '{env}' PEER_PUBLIC_KEY; env_get '{env}' RUNNER; "
                  f"env_get '{env}' MISSING || echo missing")
    assert out.stdout.split() == [PUB, "docker", "missing"]


@pytest.mark.parametrize("value,ok", [(PUB, True), (PUB[:-1], False), ("x" * 43 + "=", False),
                                      (PUB[:-2] + "B=", False)])
def test_helper_is_pubkey(value, ok):
    assert (_helper(f"is_pubkey '{value}'").returncode == 0) is ok


def test_helper_free_udp_port():
    port = int(_helper("free_udp_port").stdout)
    assert 1024 <= port <= 65535


def test_helper_detect_forced_and_none(tmp_path):
    forced = _helper("detect_runner", env={"PATH": "/usr/bin:/bin", "WG_LONE_HOST_RUNNER": "host"})
    assert forced.stdout.strip() == "host"
    # An empty PATH dir: no docker, no wg-quick -> a clear failure.
    none = subprocess.run(["/bin/bash", str(HELPER_PATH), "detect"], capture_output=True,
                          text=True, env={"PATH": str(tmp_path)})
    assert none.returncode != 0 and "no WireGuard peer runner" in none.stderr


def test_helper_down_without_state_is_a_noop(tmp_path):
    out = subprocess.run(["bash", str(HELPER_PATH), "down", str(tmp_path / "never-up")],
                         capture_output=True, text=True)
    assert out.returncode == 0


def test_helper_add_guest_rejects_bad_key(tmp_path):
    out = subprocess.run(["bash", str(HELPER_PATH), "add-guest", str(tmp_path), "nope"],
                         capture_output=True, text=True)
    assert out.returncode != 0 and "not a WireGuard public key" in out.stderr


def test_helper_docker_peer_is_loopback_only():
    body = _function(HELPER, "docker_start")
    assert '-p "127.0.0.1:$3:$3/udp"' in body and "--cap-add NET_ADMIN" in body


def test_helper_usage_range_ends_at_header():
    end = int(re.search(r"sed -n '2,(\d+)p'", HELPER).group(1))
    lines = HELPER.splitlines()
    assert lines[end - 1].startswith("#") and lines[end] == ""
