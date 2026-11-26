"""``xts-fsmagic`` proven on REAL encrypted containers (LUKS1, LUKS2, VeraCrypt).

Corpus-gated: needs ``MEMDIVER_SECRETS_CORPUS`` pointing at the acquired_secrets directory
that holds the v2b stem's ``.containers.tar`` and ``.secrets.json``. The samples are built
from the first ciphertext bytes of each container's data area, at the geometry the guest's
``dmsetup table --showkeys`` reports, and checked against the recorded ground-truth key.
Only a few KiB per container are read from the tar (no extraction of the images).
"""

import json
import os
import random
import tarfile
from collections import Counter
from pathlib import Path

import pytest

from memdiver.oracles import get_format

STEM = "ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic"
X = get_format("xts-fsmagic")
HEAD_BYTES = 8192
RANDOM_KEYS = 200
# volume -> (tar member, ground-truth dmcrypt name, make_sample geometry from `dmsetup table`)
VOLUMES = {
    # 0 98304 crypt aes-xts-plain64 <key> 0 7:0 32768 1 sector_size:4096
    "luks2": ("luks2.img", "gt_luks2", "ext4",
              dict(spec="aes-xts-plain64", sector_size=4096, data_offset=32768 * 512)),
    # 0 651264 crypt aes-cbc-essiv:sha256 <key> 0 7:1 4096
    "luks1": ("luks1.img", "gt_luks1", "xfs",
              dict(spec="aes-cbc-essiv:sha256", sector_size=512, data_offset=4096 * 512)),
    # 0 130560 crypt aes-xts-plain64 <key> 256 7:2 256  (iv_offset == data_offset / 512)
    "veracrypt": ("veracrypt.hc", "gt_veracrypt", "vfat",
                  dict(spec="aes-xts-plain64", sector_size=512, iv_mode="veracrypt",
                       data_offset=256 * 512)),
}
FS_WORD = {"ext4": "ext4", "xfs": "xfs", "vfat": "vfat"}


def _corpus():
    root = os.environ.get("MEMDIVER_SECRETS_CORPUS")
    if not root:
        pytest.skip("MEMDIVER_SECRETS_CORPUS is not set")
    root = Path(root)
    tar_path, secrets_path = (root / (STEM + ".containers.tar"), root / (STEM + ".secrets.json"))
    for path in (tar_path, secrets_path):
        if not path.is_file():
            pytest.skip("corpus file missing: %s" % path)
    return tar_path, secrets_path


@pytest.fixture(scope="module")
def real():
    """``{volume: {"key": bytes, "area": bytes, "fs": str, "geometry": dict}}`` + other keys."""
    tar_path, secrets_path = _corpus()
    secrets = json.loads(secrets_path.read_text())
    by_name = {entry["name"]: entry for entry in secrets["dmcrypt"]}
    volumes = {}
    with tarfile.open(tar_path) as tar:
        for label, (member, name, fs, geometry) in VOLUMES.items():
            entry = by_name[name]
            assert entry["fs"] == fs, "ground truth fs drifted for %s" % label
            handle = tar.extractfile(member)
            handle.seek(geometry["data_offset"])
            volumes[label] = {"key": bytes.fromhex(entry["volume_key_hex"]),
                              "area": handle.read(HEAD_BYTES), "fs": fs,
                              "geometry": geometry, "member": member}
    foreign32 = bytes.fromhex(secrets["gocryptfs"][0]["master_key_hex"])
    return {"volumes": volumes, "gocryptfs_key": foreign32}


def _oracle(vol, fs=None):
    sample = X.make_sample(vol["area"], fs=fs or vol["fs"], **vol["geometry"])
    return X.build_oracle({}, sample)


@pytest.mark.parametrize("label", list(VOLUMES))
def test_ground_truth_key_is_proven_naming_the_filesystem(real, label):
    vol = real["volumes"][label]
    assert any(vol["area"]), "data area head is all zero: container not written"
    for fs in (vol["fs"], "unknown"):  # named and unnamed filesystem both prove
        verdict = _oracle(vol, fs).verify(vol["key"])
        assert verdict["status"] == "proven", (label, fs, verdict)
        assert FS_WORD[vol["fs"]] in verdict["detail"], verdict["detail"]
        assert verdict["derived"]["fs"] == vol["fs"]
        assert verdict["derived"]["bits"] >= 64


def test_cbc_essiv_volume_is_supported_by_the_oracle(real):
    """Accept 16-, 24-, and 32-byte AES candidates for the LUKS1 CBC-ESSIV volume."""
    oracle = _oracle(real["volumes"]["luks1"])
    assert oracle.candidate_lengths == (16, 24, 32)
    assert oracle.spec == "aes-cbc-essiv:sha256"


@pytest.mark.parametrize("fs_named", [True, False])
@pytest.mark.parametrize("label", list(VOLUMES))
def test_random_keys_are_never_proven(real, label, fs_named, capsys):
    vol = real["volumes"][label]
    oracle = _oracle(vol, None if fs_named else "unknown")
    rng = random.Random(0x5EED + len(label))
    length = len(vol["key"])
    histogram = Counter(oracle.verify(rng.randbytes(length) if hasattr(rng, "randbytes")
                                      else bytes(rng.getrandbits(8) for _ in range(length)))
                        ["status"] for _ in range(RANDOM_KEYS))
    with capsys.disabled():
        print("\nVERDICTS %s fs_named=%s: %s" % (label, fs_named, dict(histogram)))
    assert histogram["proven"] == 0
    assert sum(histogram.values()) == RANDOM_KEYS
    # a named fs lets the oracle reject outright; unknown can only say "no verdict"
    assert histogram["rejected" if fs_named else "error"] == RANDOM_KEYS


@pytest.mark.parametrize("label", ["luks2", "veracrypt"])
def test_swapped_xts_halves_are_not_proven(real, label):
    vol = real["volumes"][label]
    key = vol["key"]
    swapped = key[32:] + key[:32]
    assert swapped != key
    for fs in (vol["fs"], "unknown"):
        assert _oracle(vol, fs).verify(swapped)["status"] != "proven"


@pytest.mark.parametrize("label", list(VOLUMES))
def test_another_volumes_key_is_not_proven(real, label):
    vol = real["volumes"][label]
    foreign = [v["key"] for other, v in real["volumes"].items()
               if other != label and len(v["key"]) == len(vol["key"])]
    if len(vol["key"]) == 32:  # LUKS1 has no other 32-byte volume key; use gocryptfs' master
        foreign.append(real["gocryptfs_key"])
    assert foreign
    for key in foreign:
        assert key != vol["key"]
        assert _oracle(vol).verify(key)["status"] != "proven"


def test_wrong_geometry_does_not_prove_the_real_key(real):
    """The documented geometry matters: veracrypt without its IV offset must not prove."""
    vol = real["volumes"]["veracrypt"]
    sample = X.make_sample(vol["area"], fs="vfat", spec="aes-xts-plain64", sector_size=512,
                           data_offset=256 * 512)  # iv_offset left at 0
    assert X.build_oracle({}, sample).verify(vol["key"])["status"] != "proven"
