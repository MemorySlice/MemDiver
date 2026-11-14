"""Opt-in ``--dm-ciphers`` item 15 of the vol3 capture stage (capture v2e).

Static wiring checks of ``tools/vol3_capture/secrets_stage.sh`` (flag, help, dispatch,
placement, recorded device names), a stubbed run of ``record_dmcrypt`` with the new
trailing ``k=v`` extras, and the cipher-derived XTS-half labels of
``tools/vol3_capture/residency_check.py``.
"""

from __future__ import annotations

import importlib.util
import re
import subprocess
from pathlib import Path

import pytest

CAPTURE_DIR = Path(__file__).resolve().parents[1] / "tools" / "vol3_capture"
STAGE_PATH = CAPTURE_DIR / "secrets_stage.sh"
STAGE = STAGE_PATH.read_text()
NEW_ITEMS = {
    "luks2_serpent": "item_luks2_serpent",
    "luks2_twofish": "item_luks2_twofish",
    "plain_serpent_cbc": "item_plain_serpent_cbc",
    "vc_cascade": "item_vc_cascade",
}


def _load_residency():
    spec = importlib.util.spec_from_file_location(
        "_vol3_capture_residency_check", CAPTURE_DIR / "residency_check.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


rc = _load_residency()


def _function(name: str) -> str:
    """The body of shell function NAME (from its header up to the next top-level ``}``)."""
    start = STAGE.index(f"\n{name}() {{") + 1
    end = STAGE.index("\n}\n", start)
    return STAGE[start:end + 2]


def _help_text() -> str:
    end = int(re.search(r"sed -n '2,(\d+)p'", STAGE).group(1))
    return "\n".join(STAGE.splitlines()[1:end])


def test_stage_script_syntax():
    subprocess.run(["bash", "-n", str(STAGE_PATH)], check=True)


def test_help_lists_flag_and_items():
    head = _help_text()
    assert "[--dm-ciphers]" in head and "--dm-ciphers         also plant item 15" in head
    for item in NEW_ITEMS:
        assert item in head, item


def test_help_range_ends_at_the_header_blank_line():
    lines = STAGE.splitlines()
    end = int(re.search(r"sed -n '2,(\d+)p'", STAGE).group(1))
    assert lines[end - 1] == "#" and lines[end].startswith("# Idempotent:")


def test_flag_default_and_parser():
    assert "\nDM_CIPHERS=0\n" in STAGE and "--dm-ciphers) DM_CIPHERS=1; shift ;;" in STAGE


@pytest.mark.parametrize("item,fn", sorted(NEW_ITEMS.items()))
def test_items_dispatched_only_under_flag(item, fn):
    line = f"    if (( DM_CIPHERS )); then run_item {item} {fn}; fi\n"
    main = STAGE[STAGE.index("main() {"):]
    assert main.count(line) == 1
    assert len(re.findall(rf"\b{fn}\b", main)) == 1
    assert main.index(line) > main.index("item_plain_x192")
    assert main.index(line) < main.index("run_item fscrypt")


@pytest.mark.parametrize("fn", sorted(NEW_ITEMS.values()))
def test_items_outside_pinned_aes192_span(fn):
    span = (STAGE.index("item_luks2_x192() {"), STAGE.index("ensure_veracrypt() {"))
    pos = STAGE.index(f"\n{fn}() {{")
    assert not span[0] <= pos < span[1]


def test_pinned_aes192_span_unchanged():
    body = STAGE[STAGE.index("item_luks2_x192() {"):STAGE.index("ensure_veracrypt() {")]
    assert body.count("ensure_random_key") == 2 and body.count("record_dmcrypt gt_") == 2


def test_luks2_items_record_expected_devices():
    assert ("item_luks2_serpent() { luks2_cipher_volume gt_luks2_serpent luks2_serpent "
            "serpent-xts-plain64; }") in STAGE
    assert ("item_luks2_twofish() { luks2_cipher_volume gt_luks2_twofish luks2_twofish "
            "twofish-xts-plain64; }") in STAGE
    body = _function("luks2_cipher_volume")
    assert '--cipher "${cipher}" --key-size 512 --volume-key-file "${vkf}"' in body
    assert "--link-vk-to-keyring" not in body and "luks2_link_vk_opts" not in body
    assert 'ensure_random_key "${vkf}" 64' in body
    assert 'write_sample_files "/mnt/${name}" "${label}"' in body
    assert 'record_dmcrypt "${name}" luks2' in body and "gt gap" in body


def test_plain_serpent_cbc_records_expected_device():
    body = _function("item_plain_serpent_cbc")
    assert "name=gt_plain_serpent_cbc label=plain_serpent_cbc" in body
    assert "--cipher serpent-cbc-essiv:sha256 --key-size 256" in body
    assert 'ensure_random_key "${kf}" 32' in body
    assert 'cmp -s "${kf}" "${vkf}"' in body and 'record_dmcrypt "${name}" plain' in body


def test_vc_cascade_records_every_layer_with_its_lower_device():
    body = _function("item_vc_cascade")
    assert "name=gt_vc_cascade label=vc_cascade" in body
    assert "--encryption=AES-Twofish-Serpent --hash=SHA-512" in body
    assert "--filesystem=FAT --pim=0" in body
    assert 'cryptsetup open --type tcrypt --veracrypt "${loop}" "${name}"' in body
    assert 'for layer in "${name}" "${name}_1" "${name}_2"; do' in body
    assert 'lower_dm="${lower}" cascade_top="${name}"' in body
    assert 'cascade_position:="${pos}"' in body
    assert "tcryptDump_${name}.txt" in body and "ensure_veracrypt" in body


def test_load_modules_includes_serpent_and_twofish():
    body = _function("load_modules")
    assert "serpent_generic" in body and "twofish_generic" in body


def _stub_record(tmp_path: Path, cipher: str, key: bytes, *extra: str) -> list[str]:
    fn = STAGE[STAGE.index("record_dmcrypt() {"):STAGE.index("write_sample_files() {")]
    (tmp_path / "vk").write_bytes(key)
    script = f"""
set -euo pipefail
ART={tmp_path}; FRAGS={tmp_path}/frags
dmsetup() {{ echo "0 131072 crypt {cipher} {key.hex()} 0 253:1 0"; }}
gt() {{ printf '%s\\n' "$@" >> {tmp_path}/gt_calls; }}
hex_of() {{ od -An -v -tx1 "$1" | tr -d ' \\n'; }}
{fn}
record_dmcrypt gt_vc_cascade_1 tcrypt-veracrypt /dev/loop9 /img "" "" {tmp_path}/vk pw {" ".join(extra)}
"""
    subprocess.run(["bash", "-c", script], check=True)
    return (tmp_path / "gt_calls").read_text().splitlines()


def test_record_dmcrypt_passes_trailing_extras(tmp_path):
    calls = _stub_record(tmp_path, "twofish-xts-plain64", bytes(range(64)),
                         '""', "lower_dm=gt_vc_cascade_2", "cascade_position:=1")
    assert "lower_dm=gt_vc_cascade_2" in calls and "cascade_position:=1" in calls
    assert "cipher=twofish-xts-plain64" in calls and "key_bytes:=64" in calls
    assert not any(c.startswith("keyring_vk:=") for c in calls)


def test_record_dmcrypt_without_extras_unchanged(tmp_path):
    calls = _stub_record(tmp_path, "serpent-xts-plain64", bytes(range(64)))
    assert not any(c.startswith(("lower_dm=", "keyring_vk:=")) for c in calls)


@pytest.mark.parametrize("cipher,expected", [
    ("aes-xts-plain64", "aes"),
    ("serpent-xts-plain64", "serpent"),
    ("twofish-xts-plain64", "twofish"),
    ("capi:xts(serpent)-plain64", "serpent"),
])
def test_block_cipher(cipher, expected):
    assert rc.block_cipher(cipher) == expected


def _doc(name: str, cipher: str, key: bytes) -> dict:
    return {"dmcrypt": [{"name": name, "cipher": cipher}],
            "keys": [{"id": f"{name}.volume_key", "hex": key.hex()}]}


@pytest.mark.parametrize("cipher,size,labels", [
    ("aes-xts-plain64", 64, ["aes256-half0", "aes256-half1"]),
    ("aes-xts-plain64", 48, ["aes192-half0", "aes192-half1"]),
    ("serpent-xts-plain64", 64, ["serpent256-half0", "serpent256-half1"]),
    ("twofish-xts-plain64", 64, ["twofish256-half0", "twofish256-half1"]),
])
def test_residency_labels_follow_cipher(cipher, size, labels):
    key = bytes(range(size))
    out = rc.needles(_doc("gt_x", cipher, key))
    assert out[0] == ("gt_x.volume_key", key)
    assert [label for label, _ in out[1:]] == [f"gt_x.volume_key[{lb}]" for lb in labels]
    assert out[1][1] + out[2][1] == key


def test_residency_non_xts_has_no_halves():
    out = rc.needles(_doc("gt_p", "serpent-cbc-essiv:sha256", bytes(32)))
    assert out == [("gt_p.volume_key", bytes(32))]


def test_xts_halves_default_is_aes():
    assert [lb for lb, _ in rc.xts_halves("k", bytes(32))] == ["k[aes128-half0]", "k[aes128-half1]"]
