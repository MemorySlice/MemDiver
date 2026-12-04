"""``memdiver wireguard decrypt-pcap`` and the checkout script ``tools/wireguard/decrypt_pcap.py``.

Both run :mod:`memdiver.cli._wireguard_decrypt_pcap` on the decrypter
:mod:`memdiver.core.decryption_helper.wireguard`: same arguments, same console output, same
output pcap, same exit status. The core error messages stay surface-neutral; the CLI adds the
remedy wording.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from memdiver.cli import _wireguard_decrypt_pcap as cli_tool
from memdiver.cli import build_parser
from memdiver.cli.wireguard import _cmd_wireguard
from memdiver.core.decryption_helper import wireguard
from memdiver.core.decryption_helper.wireguard import errors
from tests.test_wireguard_decrypt_pcap import KEY_A, KEY_B, _capture, _transport_doc

SCRIPT = Path(__file__).resolve().parents[1] / "tools" / "wireguard" / "decrypt_pcap.py"
EXPECTED_SUMMARY = "transport packets decrypted: 3 of 5 (1 keepalive(s))"


def _inputs(tmp_path, doc=None, text=None):
    export = tmp_path / "export.json"
    export.write_text(text if text is not None else json.dumps(doc or _transport_doc()))
    return str(_capture(tmp_path)), str(export)


def _cli(argv) -> int:
    return _cmd_wireguard(build_parser().parse_args(["wireguard", *argv]))


def test_cli_decrypt_pcap_matches_the_script_entry_point(tmp_path, capsys):
    capture, export = _inputs(tmp_path)
    tool_out, cli_out = tmp_path / "tool.pcap", tmp_path / "cli.pcap"
    assert cli_tool.main([capture, export, "-o", str(tool_out)]) == 0
    tool_streams = capsys.readouterr()
    assert _cli(["decrypt-pcap", capture, export, "--output", str(cli_out)]) == 0
    cli_streams = capsys.readouterr()
    assert cli_out.read_bytes() == tool_out.read_bytes()
    assert cli_streams.out == tool_streams.out.replace(str(tool_out), str(cli_out))
    assert EXPECTED_SUMMARY in cli_streams.out and cli_streams.err == ""


def test_cli_without_an_action_names_the_actions(capsys):
    assert _cli([]) == 1
    assert "pick an action: decrypt-pcap" in capsys.readouterr().err


def test_cli_output_is_required():
    with pytest.raises(SystemExit):
        build_parser().parse_args(["wireguard", "decrypt-pcap", "c.pcap", "k.json"])
    with pytest.raises(SystemExit):
        cli_tool.main(["c.pcap", "k.json"])


@pytest.mark.parametrize("text, expected", [
    ("not json", ": not JSON; pass the *.wg-transport.json written by --export keylog"),
    ('{"interfaces": []}', ": not a MemDiver WireGuard key export; pass the "
                           "*.wg-transport.json written by --export keylog"),
])
def test_cli_words_the_key_export_remedy(tmp_path, capsys, text, expected):
    capture, export = _inputs(tmp_path, text=text)
    assert _cli(["decrypt-pcap", capture, export, "-o", str(tmp_path / "o.pcap")]) == 2
    assert capsys.readouterr().err == "error: %s%s\n" % (export, expected)


def test_cli_reports_a_missing_file_as_bad_input(tmp_path, capsys):
    capture, _ = _inputs(tmp_path)
    missing = str(tmp_path / "missing.json")
    assert _cli(["decrypt-pcap", capture, missing, "-o", str(tmp_path / "o.pcap")]) == 2
    assert "No such file" in capsys.readouterr().err


@pytest.mark.parametrize("text, code", [
    ("not json", errors.NOT_JSON),
    ('{"interfaces": []}', errors.NOT_A_KEY_EXPORT),
    ("LOCAL_STATIC_PRIVATE_KEY = AAAA\n", errors.WIRESHARK_KEY_LOG),
])
def test_core_key_export_errors_carry_a_code_and_no_cli_flag(tmp_path, text, code):
    export = tmp_path / "export.json"
    export.write_text(text)
    with pytest.raises(wireguard.KeyExportError) as caught:
        wireguard.load_key_export(export)
    assert caught.value.code == code and caught.value.path == export
    assert "--" not in caught.value.message and caught.value.status == 400


def test_decrypt_capture_returns_the_keys_and_the_result(tmp_path):
    capture, export = _inputs(tmp_path)
    keys, result = wireguard.decrypt_capture(capture, export)
    assert keys == {0x11111111: [KEY_A], 0x22222222: [KEY_B]}
    assert (result.transport, result.decrypted, result.keepalives) == (5, 3, 1)
    assert wireguard.diagnosis(result, keys) is None


def test_building_the_cli_parser_does_not_import_the_decrypter(tmp_path):
    """Every ``memdiver`` command builds the parser: the wireguard group must stay stdlib-only."""
    code = ("import sys\n"
            "from memdiver.cli import build_parser\n"
            "build_parser()\n"
            "loaded = [m for m in sys.modules if m == 'cryptography' or m.startswith('cryptography.')\n"
            "          or m.startswith('memdiver.core.decryption_helper.wireguard')\n"
            "          or m == 'memdiver.cli._wireguard_decrypt_pcap']\n"
            "assert 'memdiver.cli._wireguard_decrypt_args' in sys.modules\n"
            "print(','.join(sorted(loaded)))\n")
    result = subprocess.run([sys.executable, "-B", "-c", code], cwd=tmp_path,
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == ""


def _run(argv, cwd):
    return subprocess.run(argv, cwd=cwd, capture_output=True, timeout=120)


def test_wrapper_script_and_memdiver_command_give_identical_bytes(tmp_path):
    capture, export = _inputs(tmp_path)
    script_out, cli_out = tmp_path / "script.pcap", tmp_path / "cli.pcap"
    script = _run([sys.executable, "-I", "-B", str(SCRIPT), capture, export, "-o", str(script_out)],
                  tmp_path)
    cli = _run([sys.executable, "-B", "-m", "memdiver.cli", "wireguard", "decrypt-pcap", capture,
                export, "-o", str(cli_out)], tmp_path)
    assert (script.returncode, cli.returncode) == (0, 0), script.stderr + cli.stderr
    assert script_out.read_bytes() == cli_out.read_bytes()
    assert cli.stdout == script.stdout.replace(str(script_out).encode(), str(cli_out).encode())
    assert EXPECTED_SUMMARY.encode() in script.stdout
    assert KEY_A.hex().encode() not in script.stdout


def test_wrapper_script_keeps_the_bad_input_exit_status(tmp_path):
    capture, export = _inputs(tmp_path, text="LOCAL_STATIC_PRIVATE_KEY = AAAA\n")
    result = _run([sys.executable, "-I", "-B", str(SCRIPT), capture, export,
                   "-o", str(tmp_path / "o.pcap")], tmp_path)
    assert result.returncode == 2 and b"Wireshark key log" in result.stderr
