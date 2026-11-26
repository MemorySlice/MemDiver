#!/usr/bin/env python3
"""Regenerate ``heap/allocators/golang_layouts_data.py`` from real Go toolchains.

Compile a small Linux program for each selected Go version and
architecture. Keep its DWARF data and disable cgo. The default
architectures are amd64 and arm64. Read the runtime layouts from
the binaries and write them to a sorted Python module.

Toolchains are discovered, never downloaded, unless ``--download`` names
versions to fetch through ``golang.org/dl``. Discovery looks at ``go`` on
PATH, ``~/sdk/go1.*`` (golang.org/dl), the ``GOTOOLCHAIN`` cache in the
module cache (``golang.org/toolchain@v0.0.1-go1.*``) and ``--toolchain``.
One toolchain per Go minor release is used: the newest patch found.

Developer tool; not shipped in the wheel. See README.md.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pprint
import re
import shutil
import subprocess  # nosec B404 - developer tool driving local go toolchains
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
DEFAULT_OUTPUT = REPO / "heap" / "allocators" / "golang_layouts_data.py"
DEFAULT_ARCHES = ("amd64", "arm64")
DUMP_TOOL = HERE / "dump_layout.go"
_VERSION = re.compile(r"^go1\.(\d+)(?:\.(\d+))?$")

PROGRAM = """package main

import "fmt"

var sink [][]byte

func main() {
\tfor i := 1; i < 64; i++ {
\t\tsink = append(sink, make([]byte, i*24))
\t}
\tfmt.Println(len(sink))
}
"""
GO_MOD = "module golayout\n\ngo 1.18\n"


@dataclass(frozen=True)
class Toolchain:
    """One local Go toolchain: its ``go`` binary, GOROOT and version."""

    go: Path
    goroot: Path
    version: str

    @property
    def key(self) -> Tuple[int, int]:
        """``(minor, patch)`` for ordering (``go1.22.12`` -> ``(22, 12)``)."""
        match = _VERSION.match(self.version)
        if not match:
            return (-1, -1)
        return int(match.group(1)), int(match.group(2) or 0)


# -- running go ----------------------------------------------------------------


def _go_env(extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Remove inherited Go build settings, then apply the requested overrides."""
    env = {k: v for k, v in os.environ.items()
           if k not in ("GOROOT", "GOFLAGS", "GOEXPERIMENT", "GOARCH", "GOOS")}
    env.update({"GOTOOLCHAIN": "local", "GO111MODULE": "on"})
    env.update(extra or {})
    return env


def _run(cmd: Sequence[str], cwd: Optional[Path] = None,
         env: Optional[Dict[str, str]] = None) -> str:
    result = subprocess.run(  # nosec B603 - fixed argv, no shell
        list(cmd), cwd=cwd, env=env or _go_env(), capture_output=True, text=True,
        check=False)
    if result.returncode:
        raise RuntimeError(f"{' '.join(cmd)} failed:\n{result.stderr.strip()}")
    return result.stdout


def probe_toolchain(go: Path) -> Optional[Toolchain]:
    """Read GOROOT and the version from a Go executable.

    Return ``None`` if the command fails or the version is unsupported.
    """
    try:
        goroot, version = _run([str(go), "env", "GOROOT", "GOVERSION"]).split()[:2]
    except (RuntimeError, OSError, ValueError):
        return None
    if not _VERSION.match(version):
        return None
    return Toolchain(go=go, goroot=Path(goroot), version=version)


# -- discovery -----------------------------------------------------------------


def _go_binary(path: Path) -> Path:
    """``path`` itself when it is a go binary, else ``path/bin/go``."""
    return path if path.is_file() else path / "bin" / "go"


def _module_cache() -> Optional[Path]:
    which = shutil.which("go")
    if which is None:
        return None
    try:
        return Path(_run([which, "env", "GOMODCACHE"]).strip())
    except RuntimeError:
        return None


def candidate_binaries(extra: Iterable[Path] = ()) -> List[Path]:
    """Every ``go`` binary worth probing, in discovery order."""
    found: List[Path] = [_go_binary(p) for p in extra]
    if shutil.which("go"):
        found.append(Path(shutil.which("go") or "go"))
    found += sorted(Path.home().glob("sdk/go1.*/bin/go"))
    cache = _module_cache()
    if cache is not None:
        found += sorted(cache.glob("golang.org/toolchain@v0.0.1-go1.*/bin/go"))
    return [p for p in found if p.is_file()]


def newest_per_minor(toolchains: Iterable[Toolchain]) -> List[Toolchain]:
    """One toolchain per Go minor release: the newest patch, oldest first."""
    best: Dict[int, Toolchain] = {}
    for tc in toolchains:
        minor = tc.key[0]
        if minor >= 0 and (minor not in best or tc.key > best[minor].key):
            best[minor] = tc
    return [best[m] for m in sorted(best)]


def discover(extra: Iterable[Path] = (), min_minor: int = 18) -> List[Toolchain]:
    """Find the newest patch per discovered minor release at or above the minimum."""
    probed = (probe_toolchain(p) for p in candidate_binaries(extra))
    usable = [tc for tc in probed if tc is not None and tc.key[0] >= min_minor]
    return newest_per_minor(usable)


def download(versions: Iterable[str]) -> List[Path]:
    """Download Go versions with golang.org/dl and return their SDK directories."""
    versions = list(versions)
    go = shutil.which("go")
    if versions and go is None:
        raise RuntimeError("--download needs a `go` on PATH")
    out: List[Path] = []
    for version in versions:
        _run([str(go), "install", f"golang.org/dl/{version}@latest"], env=_go_env())
        wrapper = Path(_run([str(go), "env", "GOPATH"]).strip()) / "bin" / version
        _run([str(wrapper), "download"])
        out.append(Path.home() / "sdk" / version)
    return out


# -- building and dumping ----------------------------------------------------------


def build_dump_tool(toolchain: Toolchain, workdir: Path) -> Path:
    """Compile ``dump_layout.go`` for the host with *toolchain*."""
    out = workdir / "dump_layout"
    _run([str(toolchain.go), "build", "-o", str(out), str(DUMP_TOOL)],
         cwd=HERE, env=_go_env({"CGO_ENABLED": "0"}))
    return out


def build_sample(toolchain: Toolchain, goarch: str, workdir: Path) -> Path:
    """Cross-compile the sample program for linux/*goarch*, DWARF kept."""
    src = workdir / f"src_{toolchain.version}_{goarch}"
    src.mkdir(parents=True, exist_ok=True)
    (src / "go.mod").write_text(GO_MOD)
    (src / "main.go").write_text(PROGRAM)
    out = src / "sample"
    # Build the file, not ".": go1.19 mis-resolves "." in some module setups.
    _run([str(toolchain.go), "build", "-trimpath", "-o", str(out), "main.go"], cwd=src,
         env=_go_env({"CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": goarch,
                      "GOCACHE": str(workdir / "gocache")}))
    return out


def dump(tool: Path, binary: Path, toolchain: Toolchain) -> dict:
    """Read one binary's layout using the GOROOT that built it."""
    return json.loads(_run([str(tool), "-goroot", str(toolchain.goroot), str(binary)]))


def collect(toolchains: Sequence[Toolchain], arches: Sequence[str],
            workdir: Path, log=print) -> Dict[str, dict]:
    """Read layouts for each toolchain and architecture, keyed by version and architecture.

    Supply at least one toolchain. The last toolchain builds the layout
    dump program used for the entire run.
    """
    tool = build_dump_tool(toolchains[-1], workdir)
    records: Dict[str, dict] = {}
    for tc in toolchains:
        for arch in arches:
            layout = dump(tool, build_sample(tc, arch, workdir), tc)
            records[f"{layout['go_version']}/{layout['goarch']}"] = layout
            log(f"  {tc.version:<10} {arch:<6} mspan={layout['structs']['runtime.mspan']['size']}")
    return records


# -- rendering -----------------------------------------------------------------------

HEADER = '''"""GENERATED by tools/go_runtime_layouts/generate.py -- do not edit.

Go runtime heap layouts read from the DWARF, symbol table and GOROOT
sources of real linux binaries, one record per ``go1.X.Y/GOARCH``.
``heap/allocators/golang_runtime.py`` builds its version profiles from
``LAYOUTS``. Regenerate with ``python tools/go_runtime_layouts/generate.py``.
"""

# fmt: off
# ruff: noqa
'''


def content_hash(toolchains: Sequence[str], layouts: Dict[str, dict]) -> str:
    """Hash the canonical JSON representation of the toolchains and layouts."""
    canonical = json.dumps({"toolchains": list(toolchains), "layouts": layouts},
                           sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def render(layouts: Dict[str, dict]) -> str:
    """The generated module's text: deterministic for equal input."""
    toolchains = sorted({key.split("/")[0] for key in layouts}, key=_version_key)
    ordered = {k: compact_record(layouts[k]) for k in sorted(layouts, key=_record_key)}
    body = pprint.pformat(ordered, width=100, sort_dicts=True, compact=True)
    return (HEADER
            + f"\nTOOLCHAINS = {tuple(toolchains)!r}\n"
            + f'CONTENT_SHA256 = "{content_hash(toolchains, ordered)}"\n\n'
            + f"LAYOUTS = {body}\n")


def compact_record(layout: dict) -> dict:
    """*layout* with each struct field as a ``(name, offset, size, type)`` tuple.

    Accept both field dictionaries and already compact field records.
    """
    structs = {name: {"size": st["size"], "fields": tuple(_field_tuple(f) for f in st["fields"])}
               for name, st in layout["structs"].items()}
    return {**layout, "structs": structs}


def _field_tuple(field) -> tuple:
    if isinstance(field, dict):
        return (field["name"], field["offset"], field["size"], field["type"])
    return tuple(field)


def _version_key(version: str) -> Tuple[int, int]:
    match = _VERSION.match(version)
    return (int(match.group(1)), int(match.group(2) or 0)) if match else (-1, -1)


def _record_key(key: str) -> Tuple[Tuple[int, int], str]:
    version, arch = key.split("/")
    return _version_key(version), arch


# -- command line ---------------------------------------------------------------------


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--toolchain", action="append", type=Path, default=[],
                        help="extra GOROOT or go binary (repeatable)")
    parser.add_argument("--arch", action="append", default=None,
                        help="GOARCH to cover (repeatable; default amd64 + arm64)")
    parser.add_argument("--min-minor", type=int, default=18,
                        help="ignore toolchains older than go1.<N> (default 18)")
    parser.add_argument("--download", action="append", default=[], metavar="go1.X.Y",
                        help="fetch this version via golang.org/dl first (uses the "
                             "network; never done without this flag)")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--check", action="store_true",
                        help="do not write; exit 1 when the output would change")
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    extra = list(args.toolchain) + download(args.download)
    toolchains = discover(extra, args.min_minor)
    if not toolchains:
        print("no Go toolchain found (go on PATH, ~/sdk/go1.*, --toolchain)", file=sys.stderr)
        return 2
    print("toolchains:", ", ".join(tc.version for tc in toolchains))
    with tempfile.TemporaryDirectory(prefix="go_layouts_") as tmp:
        layouts = collect(toolchains, args.arch or DEFAULT_ARCHES, Path(tmp))
    return write_or_check(render(layouts), args.output, args.check)


def write_or_check(text: str, output: Path, check: bool) -> int:
    current = output.read_text() if output.exists() else None
    if check:
        print("up to date" if current == text else f"DRIFT: {output} would change")
        return 0 if current == text else 1
    output.write_text(text)
    print(f"wrote {output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
