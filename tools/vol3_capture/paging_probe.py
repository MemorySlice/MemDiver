#!/usr/bin/env python3
"""Report paging evidence as JSON from inside the Linux guest.

On x86-64, report five levels if the kernel exposes the `la57` flag or
a test mapping reaches address 2^47 or above. Otherwise report four.
Include matching boot log lines for context. Leave page-table depth
unset on other architectures.
"""

from __future__ import annotations

import ctypes
import json
import mmap
import platform
import subprocess

HINT = 1 << 50


def mmap_above_47bit() -> bool | None:
    """Test where the kernel places a requested mapping. Return ``None`` on failure."""
    libc = ctypes.CDLL(None, use_errno=True)
    libc.mmap.restype = ctypes.c_void_p
    libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
                          ctypes.c_int, ctypes.c_int, ctypes.c_long]
    flags = mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS
    addr = libc.mmap(HINT, 4096, mmap.PROT_READ, flags, -1, 0)
    if addr in (None, ctypes.c_void_p(-1).value):
        return None
    libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    libc.munmap(addr, 4096)
    return addr >= (1 << 47)


def cpuinfo_flag(flag: str) -> bool:
    with open("/proc/cpuinfo", encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("flags"):
                return flag in line.split(":", 1)[1].split()
    return False


def dmesg_lines() -> list[str]:
    try:
        out = subprocess.run(["dmesg"], capture_output=True, text=True, check=False).stdout
    except OSError:
        return []
    return [ln.strip() for ln in out.splitlines() if "5-level" in ln or "la57" in ln.lower()]


def main() -> None:
    high = mmap_above_47bit()
    la57 = cpuinfo_flag("la57") if platform.machine() == "x86_64" else None
    levels = 5 if (la57 or high) else 4
    print(json.dumps({
        "machine": platform.machine(), "cpuinfo_la57": la57,
        "mmap_above_47bit": high, "dmesg": dmesg_lines(),
        "page_table_levels": levels if platform.machine() == "x86_64" else None,
    }))


if __name__ == "__main__":
    main()
