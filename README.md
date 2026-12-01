# MemDiver: Differential Key Recovery from Process Memory Dumps

Workbench for locating, verifying and extracting cryptographic keys by comparing several memory dumps of the same program.

## Abstract

MemDiver compares N memory dumps of one program, each taken in a separate run, and keeps only the bytes whose value differs from run to run while code and static data stay constant. A per-byte consensus and variance across the dumps, combined with entropy and allocator knowledge, reduces megabytes of captured memory to a short list of key-sized candidates. Each candidate is tested against a decryption oracle (a packet capture, an encrypted vault sample, a disk header or a user-supplied script), so a reported key is one that actually decrypts data. The confirmed key and its surrounding bytes are then turned into a self-checking Volatility 3 plugin that finds the same key in dumps the tool has never seen.

## Use Cases

| Use case | What MemDiver provides |
|---|---|
| Decrypting captured TLS traffic | TLS 1.2 / 1.3 secrets confirmed against records of a real pcap, exported as an NSS key log for Wireshark |
| Opening an encrypted gocryptfs vault, LUKS or VeraCrypt volume | Master or volume key proven against a vault sample or volume header |
| Studying where a library keeps its keys | Locations of a known key in every dump, its copies, and the dumps it is absent from |
| Writing a key-extraction plugin for a new program | Variance-reduced candidates, oracle-verified hits and an emitted Volatility 3 plugin with YARA rule |
| Heap-resident keys across cold boots or restarts | Heap block pairing for Android Scudo, Windows NT / segment heap and Go heaps |
| Analysis of full memory images | Process views, ISF profiling and Volatility 3 plugin runs collected into a queryable case |

## Components

| Component | Entry point | Purpose |
|---|---|---|
| Command-line interface | `memdiver <subcommand>` | 57 non-interactive subcommands for batch and CI use |
| Web UI | `memdiver web` | React workspace on a FastAPI backend: hex viewer, consensus overlay, entropy, pipeline runs |
| MCP server | `memdiver mcp` | 139 tools, 8 prompts and 4 resource templates over stdio for AI assistants |
| Python library | `import memdiver` | Open and convert dumps, run consensus, reduction, brute force and plugin emission |
| Volatility 3 plugins | `vol -p "$(memdiver vol3 plugin-dir)" ...` | Key extraction from Linux images and `.msl` slices; see [vol3plugins/README.md](https://github.com/MemorySlice/MemDiver/blob/main/vol3plugins/README.md) |
| Memory Slice (`.msl`) | `memdiver import` | Process-centric dump container with integrity chain, optional compression and encryption |
| Marimo sandbox | `memdiver ui` | Optional notebook interface with five additional research views |

## Requirements

- Python 3.11 or later (tested on 3.11 and 3.12)
- Two or more dumps of the same program for differential analysis (three or more for a variance-based reduction)
- An oracle for verification: a packet capture, a format sample (gocryptfs, LUKS, XTS, AEAD, SSH, X25519) or an oracle script
- Volatility 3 2.27 or 2.28 for the plugins (other 2.x releases not tested)
- cmake and a C compiler for ML-KEM / hybrid `.msl` encryption (liboqs is built on first use)
- LLDB from the operating system for `memdiver experiment` with the LLDB backend

## Installation

```bash
# Library, CLI, web UI, MCP server and pcap oracle
pip install memdiver

# Volatility 3 for the plugins
pip install "memdiver[vol]"

# MemSlicer and Frida tools for live capture
pip install "memdiver[capture]"

# Marimo notebook interface (memdiver ui)
pip install "memdiver[marimo]"

# Memory images and Linux ISF profiling (pakunoda, Volatility 3)
pip install "memdiver[image]"

# Marimo, Volatility 3, disassembly and agent chat
pip install "memdiver[all]"

# Documentation toolchain and contributor tooling
pip install "memdiver[docs]" "memdiver[dev]"
```

Notes:

- Install `capture` and `marimo` in separate environments: their WebSocket dependencies conflict.
- The legacy extras `api`, `mcp`, `pcap`, `experiment` and `crypto` add nothing.
- A command that misses a dependency names the `pip install` or the operating-system action that provides it.
- [pakunoda](https://github.com/monkeywave/pakunoda) and Volatility 3 are separate third-party tools, imported lazily and never vendored.
- The `samples/` directory is not part of the wheel. Clone the repository to use it.

## Quick Start

The repository ships two process slices of a running gocryptfs daemon, each from a separate session with its own master key, plus one vault sample per session. The example recovers the first session's key without knowing it.

```bash
# Unpack the samples (the gzip wrapper is repository packaging only)
gunzip -k samples/*.msl.gz

# Compare both dumps, reduce, brute-force with the gocryptfs oracle, emit a plugin
memdiver pipeline run samples/gocryptfs_aes.msl samples/gocryptfs_xchacha.msl \
    --oracle-kind gocryptfs-gcm --oracle-sample samples/gocryptfs_aes.oracle \
    --output-dir run -o run.json
```

```
15:53:21 memdiver.engine.candidate_pipeline WARNING N=2 < 3; variance is unreliable, falling back to entropy-only
...
memdiver pipeline run: Recovered (brute force verified 2 hit(s) at the run's floor); hits=2 plugin=run/emit_plugin/memdiver_plugin.py template=proven method=positional (auto)
```

The run took 9.4 s on an Apple M1 Max, plugin emit included:

| Stage | Result |
|---|---|
| Bytes compared | 71,303,168 |
| High-entropy bytes kept | 470,325 in 93 ranked regions |
| 32-byte candidates tested | 467,442 (stride 1, full coverage) |
| Oracle-verified hits | 2: the aes master key at `0xc0000bc220` and `0xc0000bc4a0` |

Exit status: 0 recovered, 2 absent, 3 inconclusive. With only two dumps the reduction falls back to entropy; three or more dumps enable the variance filter.

The emitted plugin proves its own rows. Under the default `--template auto` the reference key is the brute-force hit, the second session's key is found at the same anchor and proven from that session's memory, and the plugin's self-test proves 4 rows across both sessions (`summary.emit.keys` names the proof of each dump's key). Without a first-party format oracle, or with fewer than two dumps that hold a key, `auto` emits the oracle-less anchor plugin and records the cause under `pipeline.emit.anchor_fallback`. `memdiver vol3 synthesize` builds the same kind of plugin from keys that are already known; the repository ships one as `samples/plugins/memdiver_gocryptfs.py`.

```bash
# Run the synthesized plugin under stock Volatility 3
vol -p "$(memdiver vol3 plugin-dir);samples/plugins" -f samples/gocryptfs_aes.msl \
    memdiver_gocryptfs.MemDiverSynthGocryptfs --oracle-sample samples/gocryptfs_aes.oracle
```

```
Volatility 3 Framework 2.27.0

KeyOffset	KeyHex	KeyEntropy	KeyLength	PatternOffset	StaticRatio	Proven	Detail	Scope

0xc0000bc220	ee2813d66ee64fd0a1eb7b2efa58b92f5315fd27e6017d81693e552bf57859a2	4.9375	32	0xc0000bc1e0	0.8	oracle:gocryptfs-gcm	via anchor; aes-gcm block 0 authenticated	msl:65219
0xc0000bc4a0	ee2813d66ee64fd0a1eb7b2efa58b92f5315fd27e6017d81693e552bf57859a2	4.9375	32	0xc0000bc460	0.8	oracle:gocryptfs-gcm	via anchor; aes-gcm block 0 authenticated	msl:65219
```

The key shown is a public demo key listed in `samples/samples.json`. The full walkthrough, including the tampered and encrypted slices, the SSH and WireGuard samples and the plugin synthesis step, is in the validation guide [samples/README.md](https://github.com/MemorySlice/MemDiver/blob/main/samples/README.md).

A key that is already known is located in every dump with `locate-key`:

```bash
# Exit 0: found, 3: provably absent, 2: nothing searchable
memdiver locate-key samples/gocryptfs_aes.msl samples/gocryptfs_xchacha.msl --key-hex <hex> -o loc.json
```

The same search from Python:

```python
from pathlib import Path
import memdiver

with memdiver.open_dump(Path("samples/gocryptfs_aes.msl")) as src:
    print(src.format_name, src.size)       # msl 71303168
    print(src.find_all(bytes.fromhex("ee2813d6...")))  # offsets in the captured-memory view
```

## Heap-aware Reduction

Positional comparison assumes that byte *i* is the same object in every dump. Heap objects of separately started processes sit at different addresses, so a heap method pairs allocator blocks across the dumps instead and compares the paired blocks.

| Method | Dumps it applies to |
|---|---|
| `positional` | Same-offset consensus over module, VA or file-offset alignment; heap bytes labelled by `heap_policy` |
| `scudo` | Android processes across cold boots (Scudo allocator) |
| `windows_heap` | Separately started Windows processes (segment and NT heap) |
| `go_heap` | Separately started Go processes (Go heap slots) |
| `auto` | Default. Picks one of the above from the dumps; encrypted dumps always get `positional` |

```bash
# Show which method auto would pick, then run with it
memdiver pipeline suggest-method run_*/memslicer.msl
memdiver pipeline run run_*/memslicer.msl --output-dir out --oracle oracle.py --method go_heap
```

Method selection, refusals and the `candidates.json` format: [Heap-aware reduction](https://memoryslice.github.io/MemDiver/heap_reduction/index.html).

## Command-Line Overview

`memdiver` with no arguments starts the web UI. `memdiver <cmd> --help` documents every subcommand; the full reference is the [CLI reference](https://memoryslice.github.io/MemDiver/user_guide/cli_reference.html).

| Group | Subcommands |
|---|---|
| Interfaces | `web` · `ui` · `notebook` · `mcp` |
| Capture | `experiment` · `capture` |
| `.msl` conversion and keys | `import` · `import-dir` · `gen-kem-key` |
| Single-dump analysis | `analyze` · `scan` · `batch` · `verify` · `inspect` · `heap` · `strings` · `disasm` · `keys` · `yara` · `scan-yara` · `fixtures` |
| Consensus | `consensus` · `consensus-begin` · `consensus-add` · `consensus-finalize` · `consensus-window` · `consensus-regions` · `consensus-reference` · `consensus-anchor` |
| Pipeline | `pipeline` · `search-reduce` · `analyze-candidates` · `brute-force` · `n-sweep` · `auto-floor` · `emit-plugin` |
| Known secret, signatures and detectors | `export` · `locate-key` · `locate-field-pairs` · `export-key-pattern` · `score-detector` · `verify-plugin` · `oracle` |
| Packet captures | `inspect-pcap` · `inspect-pcap-protocols` · `verify-pcap-candidate` · `export-keylog` |
| Artifact models | `propose-layout` · `model-build` · `model-export` · `model-validate` · `xref-pointers` |
| Images and cases | `image` · `isf` · `vol3` · `case` · `annotations` |

Packet-capture verification works in two steps: `inspect-pcap` lists the TLS sessions in a capture, then `brute-force --pcap` confirms that a candidate decrypts their records. `--key-sizes` must match the secret, not the record key: `32` for a TLS 1.3 traffic secret, `48` for a TLS 1.2 master secret. Details: [pcap oracle](https://github.com/MemorySlice/MemDiver/blob/main/docs/oracle/pcap_oracle.md).

```bash
# List TLS sessions, confirm a candidate, export the key log
memdiver inspect-pcap /abs/path/to/traffic.pcap
memdiver brute-force --candidates candidates.json --dump reference.msl \
    --pcap /abs/path/to/traffic.pcap --key-sizes 32 -o hits.json
memdiver export-keylog --secrets secrets.json -o session.keylog
```

## Web UI

```bash
# Start the backend and open http://127.0.0.1:8080
memdiver web
```

| [Workspace](https://memoryslice.github.io/MemDiver/user_guide/web_ui_tour.html#workspace-default-layout) | [Hex + overlay](https://memoryslice.github.io/MemDiver/visualizations/hex.html) | [Entropy](https://memoryslice.github.io/MemDiver/visualizations/entropy.html) | [Consensus](https://memoryslice.github.io/MemDiver/visualizations/consensus.html) |
|---|---|---|---|
| <img alt="Workspace" src="https://raw.githubusercontent.com/MemorySlice/MemDiver/main/docs/_static/screenshots/04_workspace_default.png" width="220"> | <img alt="Hex viewer with consensus overlay" src="https://raw.githubusercontent.com/MemorySlice/MemDiver/main/docs/_static/screenshots/05_hex_with_overlay.png" width="220"> | <img alt="Entropy profile" src="https://raw.githubusercontent.com/MemorySlice/MemDiver/main/docs/_static/screenshots/06_entropy_tab.png" width="220"> | <img alt="Consensus view" src="https://raw.githubusercontent.com/MemorySlice/MemDiver/main/docs/_static/screenshots/07_consensus_tab.png" width="220"> |

- The API is open by default and bound to localhost. Setting `MEMDIVER_API_TOKEN` requires the token on every `/api/`, `/ws/` and `/notebook` route (`Authorization: Bearer`, `X-API-Key`, or `?token=` for WebSockets).
- `memdiver web` refuses a non-localhost `MEMDIVER_HOST` without a token unless `MEMDIVER_ALLOW_INSECURE=1` is set.
- Charts render with Plotly or a dependency-free SVG backend (Settings → Display → Chart backend).
- An optional agent chat panel drives the MCP tools from the UI (`pip install "memdiver[agent]"`; see [agent chat](https://github.com/MemorySlice/MemDiver/blob/main/docs/user_guide/agent_chat.md)).

To register the MCP server with Claude Desktop or Claude Code:

```json
{
  "mcpServers": {
    "memdiver": { "command": "memdiver", "args": ["mcp"] }
  }
}
```

## Memory Slice Format

MemDiver reads and writes the Memory Slice (`.msl`) container: a process-centric snapshot of memory regions, modules, threads and metadata with a BLAKE3 or SHA-256 integrity chain, optional zstd / lz4 compression and optional AES-256-GCM or ML-KEM hybrid encryption. Raw, ELF core, Minidump, gdb and LLDB dumps convert to `.msl` with `memdiver import`.

- Specification and conformance fixtures: [MemorySlice/memslice-spec](https://github.com/MemorySlice/memslice-spec)
- In-repository summary: [docs/file_formats/msl_v1_1_0.md](https://github.com/MemorySlice/MemDiver/blob/main/docs/file_formats/msl_v1_1_0.md)

## Documentation

| Topic | Link |
|---|---|
| Full documentation | <https://memoryslice.github.io/MemDiver/> |
| Quickstarts (web, CLI, MCP, library, experiment, image) | [docs/quickstart](https://memoryslice.github.io/MemDiver/quickstart/index.html) |
| Locating a known key | [locate_key](https://memoryslice.github.io/MemDiver/user_guide/locate_key.html) |
| Heap-aware reduction | [heap_reduction](https://memoryslice.github.io/MemDiver/heap_reduction/index.html) |
| Volatility 3 plugins | [vol3plugins/README.md](https://github.com/MemorySlice/MemDiver/blob/main/vol3plugins/README.md), [docs/vol3](https://github.com/MemorySlice/MemDiver/blob/main/docs/vol3/README.md) |
| Sample validation guide | [samples/README.md](https://github.com/MemorySlice/MemDiver/blob/main/samples/README.md) |
| Architecture | [architecture](https://memoryslice.github.io/MemDiver/architecture/index.html) |
| Algorithms | [algorithms](https://memoryslice.github.io/MemDiver/algorithms/index.html) |
| Contributing | [contributing](https://memoryslice.github.io/MemDiver/contributing/index.html) |
| Changelog | [CHANGELOG.md](https://github.com/MemorySlice/MemDiver/blob/main/CHANGELOG.md) |

## Limitations

- Two dumps give an entropy-only reduction. The variance filter needs three or more.
- `pipeline run` emits a self-proving plugin only with a first-party format oracle (`--oracle-kind`) and at least two dumps that hold a key. Otherwise the default `--template auto` falls back to the anchor plugin, which has no oracle; its rows are `unverified`.
- `vol3 discover` on native `.msl` slices runs without pointer propagation (warning `discover.propagation_skipped`), because propagation needs a VMA listing on every dump.
- Encrypted dumps never select a heap method under `auto`. Name the method explicitly.
- Heap methods build no positional consensus: N-sweep, escalation and region filters do not apply to them.
- `memdiver.gocryptfs.GocryptfsKeys` needs the Go runtime metadata of the process; the heap-only sample slices do not contain it.
- Volatility 3 is not part of the base install, and only releases 2.27 and 2.28 are tested.

## Citation

```bibtex
@article{baier2026memory,
  title={Memory Slice: A Process-Centric Dump Format for Differential Memory Analysis and Volatility 3 Plugin Synthesis},
  author={Baier, Daniel and Lambertz, Martin},
  journal={Digital Threats: Research and Practice},
  year={2026},
  publisher={ACM, New York, NY},
  doi={10.1145/3848418},
  url={https://doi.org/10.1145/3848418}
}
```

GitHub's "Cite this repository" button reads the same reference from [CITATION.cff](https://github.com/MemorySlice/MemDiver/blob/main/CITATION.cff).

## Release Process

1. Bump `version` in `pyproject.toml` and move the `[Unreleased]` block of `CHANGELOG.md` under the new version.
2. Tag `vX.Y.Z` and push the tag.
3. `.github/workflows/publish.yml` builds the React bundle and the wheel, then publishes to PyPI through OIDC trusted publishing. `gh workflow run publish.yml` publishes a dry run to test.pypi.org.
4. `.github/workflows/docs.yml` deploys the documentation to <https://memoryslice.github.io/MemDiver/>.

## License

Apache License 2.0. See [LICENSE](https://github.com/MemorySlice/MemDiver/blob/main/LICENSE).
