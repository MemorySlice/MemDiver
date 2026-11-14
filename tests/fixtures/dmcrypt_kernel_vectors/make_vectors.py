"""Generate dm-crypt test vectors with a REAL Linux kernel (Docker, privileged).

Every case is encrypted by the kernel's own dm-crypt target, so the vectors pin MemDiver's
``aes.dm_decrypt_unit`` to what Linux actually writes to disk, for every key size
(AES-128/192/256-XTS, Serpent and Twofish XTS/CBC), IV mode and sector geometry listed in ``CASES``. Keys and plaintext
are derived deterministically from ``SEED``, so a rerun on any kernel must reproduce the
committed ``vectors.json`` byte for byte (``--check``).

Usage (needs Docker with ``--privileged`` and network for apt)::

    python tests/fixtures/dmcrypt_kernel_vectors/make_vectors.py [--check] [--keep DIR]

The device-mapper node is created with ``dmsetup mknodes``: a container has no udev, and
without the node ``dd of=/dev/mapper/X`` silently writes a regular file instead.
"""
import argparse
import base64
import hashlib
import json
import shutil
import subprocess  # nosec B404 - runs docker with a fixed argv
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "vectors.json"
SEED = b"memdiver-dmcrypt-kernel-vectors/1"
IMAGE = "ubuntu:24.04"
DEVICE_BYTES = 3 * 4096  # three 4 KiB units = 24 dm sectors
STORED_UNITS = (1, 2)  # skip unit 0 so every vector starts at a nonzero sector

# (cipher spec, key bytes, sector size, iv_large_sectors, iv_offset in 512-byte sectors)
CASES = [
    (spec, key_bytes, sector, large, iv_offset)
    for spec in ("aes-xts-plain64", "aes-xts-plain", "aes-xts-plain64be", "aes-xts-essiv:sha256")
    for key_bytes in (32, 48, 64)
    for sector, large, iv_offset in ((512, False, 7), (4096, True, 8), (4096, False, 8))
] + [
    (spec, key_bytes, 512, False, 7)
    for spec in ("aes-cbc-plain64", "aes-cbc-plain64be", "aes-cbc-essiv:sha256")
    for key_bytes in (16, 24, 32)
]
# Serpent and Twofish (appended, so every AES id above, and with it every AES vector, is unchanged).
CASES += [
    (cipher + spec, key_bytes, sector, large, iv_offset)
    for cipher in ("serpent", "twofish")
    for spec in ("-xts-plain64", "-xts-plain", "-xts-plain64be", "-xts-essiv:sha256")
    for key_bytes in (32, 48, 64)
    for sector, large, iv_offset in ((512, False, 7), (4096, True, 8))
] + [
    (cipher + spec, key_bytes, 512, False, 7)
    for cipher in ("serpent", "twofish")
    for spec in ("-cbc-plain64", "-cbc-plain64be", "-cbc-essiv:sha256")
    for key_bytes in (16, 24, 32)
]
EQUAL_HALVES = [("aes-xts-plain64", key_bytes, 512, False, 7) for key_bytes in (32, 48, 64)]


def case_id(case, equal_halves=False):
    spec, key_bytes, sector, large, iv_offset = case
    suffix = "-equal" if equal_halves else ""
    return "%s-k%d-s%d%s-iv%d%s" % (spec.replace(":", "_"), key_bytes, sector,
                                    "-large" if large else "", iv_offset, suffix)


def stream(label, length):
    """Deterministic bytes: SHA-256(SEED || label || counter) concatenated."""
    out, counter = bytearray(), 0
    while len(out) < length:
        out += hashlib.sha256(SEED + label.encode() + counter.to_bytes(8, "big")).digest()
        counter += 1
    return bytes(out[:length])


def case_key(cid, key_bytes, equal_halves):
    if not equal_halves:
        return stream("key/" + cid, key_bytes)
    half = stream("key/" + cid, key_bytes // 2)
    return half + half


def table_line(case, key_hex):
    spec, _key_bytes, sector, large, iv_offset = case
    opts = []
    if sector != 512:
        opts.append("sector_size:%d" % sector)
    if large:
        opts.append("iv_large_sectors")
    tail = (" %d %s" % (len(opts), " ".join(opts))) if opts else ""
    return "0 %d crypt %s %s %d {dev} 0%s" % (DEVICE_BYTES // 512, spec, key_hex, iv_offset, tail)


def container_script(jobs):
    lines = ["set -u", "apt-get update -qq >/dev/null && apt-get install -y -qq dmsetup >/dev/null 2>&1",
             "uname -r > /w/kernel.txt"]
    for cid, table in jobs:
        lines += [
            "truncate -s %d /dev/shm/%s.img; L=$(losetup -f --show /dev/shm/%s.img)" % (DEVICE_BYTES, cid, cid),
            "if dmsetup create v --table \"%s\" 2>/w/%s.err; then" % (table.replace("{dev}", "$L"), cid),
            "  dmsetup mknodes v; test -b /dev/mapper/v || echo 'no dm node' >> /w/%s.err" % cid,
            "  dd if=/w/%s.plain of=/dev/mapper/v bs=4096 oflag=direct conv=fsync status=none" % cid,
            "  dmsetup remove v",
            "  cp /dev/shm/%s.img /w/%s.cipher" % (cid, cid),
            "fi; losetup -d $L; rm -f /dev/shm/%s.img" % cid,
        ]
    lines.append("grep -E '^(name|driver) ' /proc/crypto | paste - - | grep -E 'xts|cbc|essiv|serpent|twofish' | sort -u > /w/drivers.txt")
    return "\n".join(lines) + "\n"


def all_jobs():
    for case in CASES:
        yield case, False
    for case in EQUAL_HALVES:
        yield case, True


def unit_bytes(case):
    return case[2]


def run_kernel(work):
    jobs = []
    for case, equal in all_jobs():
        cid = case_id(case, equal)
        key = case_key(cid, case[1], equal)
        (work / (cid + ".plain")).write_bytes(stream("plain/" + cid, DEVICE_BYTES))
        jobs.append((cid, table_line(case, key.hex())))
    (work / "run.sh").write_text(container_script(jobs))
    argv = ["docker", "run", "-i", "--rm", "--privileged", "-v", "%s:/w" % work, IMAGE, "bash", "/w/run.sh"]
    subprocess.run(argv, check=True)  # nosec B603 - fixed argv, no shell


def stored_ciphertext(case, cipher):
    size = unit_bytes(case)
    first = STORED_UNITS[0] * 4096 // size if size == 4096 else STORED_UNITS[0] * 8
    count = 1 if size == 4096 else 2
    return first, cipher[first * size:(first + count) * size]


def collect(work):
    vectors = []
    for case, equal in all_jobs():
        spec, key_bytes, sector, large, iv_offset = case
        cid = case_id(case, equal)
        cipher_path = work / (cid + ".cipher")
        record = {"id": cid, "spec": spec, "key_bytes": key_bytes, "sector_size": sector,
                  "iv_large_sectors": large, "iv_offset": iv_offset, "equal_halves": equal,
                  "key": case_key(cid, key_bytes, equal).hex()}
        if not cipher_path.exists():
            record["kernel_rejected"] = (work / (cid + ".err")).read_text().strip()
        else:
            first_unit, data = stored_ciphertext(case, cipher_path.read_bytes())
            record.update(first_unit=first_unit, ciphertext_b64=base64.b64encode(data).decode())
        vectors.append(record)
    drivers = sorted(set((work / "drivers.txt").read_text().split("\n")) - {""})
    return {"format": "memdiver-dmcrypt-kernel-vectors/1",
            "seed": SEED.decode(), "device_bytes": DEVICE_BYTES,
            "plaintext": "SHA-256(seed || 'plain/' || id || BE64 counter) stream; unit u of the "
                         "device is plaintext[u*sector_size:(u+1)*sector_size]",
            "kernel": (work / "kernel.txt").read_text().strip(), "drivers": drivers,
            "vectors": vectors}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--check", action="store_true", help="compare with vectors.json instead of writing")
    parser.add_argument("--keep", type=Path, help="keep the work directory here")
    args = parser.parse_args(argv)
    work = Path(tempfile.mkdtemp(prefix="dmvec-"))
    try:
        run_kernel(work)
        data = collect(work)
    finally:
        if args.keep:
            shutil.copytree(work, args.keep, dirs_exist_ok=True)
        shutil.rmtree(work, ignore_errors=True)
    if args.check:
        old = json.loads(OUT.read_text())
        same = old["vectors"] == data["vectors"]
        print("vectors identical to the committed fixture: %s (kernel %s)" % (same, data["kernel"]))
        return 0 if same else 1
    OUT.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n")
    print("wrote %s: %d vectors, %d rejected by the kernel, kernel %s" % (
        OUT.name, len(data["vectors"]), sum("kernel_rejected" in v for v in data["vectors"]), data["kernel"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
