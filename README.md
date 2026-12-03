<p align="center">
  <img src="https://raw.githubusercontent.com/MemorySlice/MemDiver/main/docs/_static/wordmark.svg"
       alt="MemDiver" height="90" align="middle"/>
  <img src="https://raw.githubusercontent.com/MemorySlice/MemDiver/main/docs/_static/logo_readme.png"
       alt="MemDiver logo: a diver descending toward a golden key inside a teal memory blob"
       width="220" align="middle"/>
</p>

<p align="center"><em>An interactive workbench for exploring memory dumps, recovering keys, and building Volatility 3 plugins.</em></p>

<p align="center">
  <a href="https://github.com/MemorySlice/MemDiver/actions/workflows/ci.yml"><img alt="CI status on main" src="https://github.com/MemorySlice/MemDiver/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://pypi.org/project/memdiver/"><img alt="PyPI version" src="https://img.shields.io/pypi/v/memdiver.svg"></a>
  <a href="https://pypi.org/project/memdiver/"><img alt="Supported Python versions" src="https://img.shields.io/pypi/pyversions/memdiver.svg"></a>
  <a href="https://github.com/MemorySlice/MemDiver/blob/main/LICENSE"><img alt="License Apache-2.0" src="https://img.shields.io/badge/License-Apache_2.0-blue.svg"></a>
  <a href="https://memoryslice.github.io/MemDiver/"><img alt="Documentation" src="https://img.shields.io/badge/docs-gh--pages-brightgreen.svg"></a>
  <img alt="MCP enabled" src="https://img.shields.io/badge/MCP-enabled-8A2BE2.svg">
</p>

<p align="center">
  <a href="https://memoryslice.github.io/MemDiver/">Documentation</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#volatility-3-plugins">Volatility 3 plugins</a> ·
  <a href="https://github.com/MemorySlice/MemDiver/blob/main/samples/README.md">Samples</a>
</p>

<p align="center">
  <img src="docs/_static/screenshots/12_workspace_loaded_dark.png"
       alt="MemDiver workspace with a Memory Slice capture loaded in the dark theme" width="49%"/>
  <img src="docs/_static/screenshots/13_workspace_loaded_light.png"
       alt="MemDiver workspace with a Memory Slice capture loaded in the light theme" width="49%"/>
</p>
<p align="center"><sub>Explore the same capture in dark and light themes.</sub></p>

# MemDiver

MemDiver is an interactive workbench for identifying and analyzing data structures in memory dumps. It brings hex inspection, entropy analysis, known-key search, heap inspection, and differential analysis into a browser-based workspace. With its optional image integration, you can also explore full memory images, inspect individual processes, and run Volatility 3 plugins.

The [full-memory-image walkthrough](docs/user_guide/web_ui_tour.md#memory-image-wizard-and-profile) shows the Linux and Windows workflows, from choosing symbols to locating a process or plugin result in hex.

A central workflow is **cryptographic key recovery**. Compare captures of the same program, narrow down candidate locations, and check candidates against evidence such as captured traffic, encrypted files, or cryptographic relationships within memory. For supported targets, MemDiver can turn verified key locations into reusable Volatility 3 plugins for subsequent captures.

Use the **web UI** for interactive exploration, the **CLI and Python library** for automation, or the **MCP server** to connect an AI assistant to the analysis tools.

## Features

- **Interactive memory exploration.** Inspect bytes, strings, entropy, and memory regions in a dockable workspace. Follow pointers, annotate findings, and examine candidate structures.
- **Differential analysis.** Compare captures of the same program to distinguish stable structure from changing data. Supported heap methods pair allocator blocks across process restarts.
- **Key discovery and verification.** Locate known secrets, search for unknown keys, and test candidates with format or protocol oracles. Results explain which check passed, failed, or could not be performed.
- **Full memory images.** Open kernel and process views, compare sibling processes, extract process slices, and collect Volatility 3 results in a queryable case. Linux profile reconstruction is available through the optional pakunoda integration.
- **Volatility 3 plugins.** Use the bundled extraction plugins or generate a plugin from observed key locations. Supported generated plugins include an oracle to check their findings.
- **Automation and research.** Run analysis through the CLI, Python, or MCP. Add the optional Marimo sandbox for notebook workflows.
- **Memory Slice support.** Read and write process captures with memory-region metadata, explicit page states, integrity verification, and optional compression and encryption.

## Quick start

Requires **Python 3.11 or later**.

```bash
pip install memdiver
memdiver
```

Open [http://127.0.0.1:8080](http://127.0.0.1:8080) to start exploring. Running `memdiver` without arguments is equivalent to `memdiver web`. Use `memdiver web --port N` to choose a port.

The base installation includes the web UI, CLI, Python library, MCP server, and TLS packet-capture oracle. You can inspect a single dump immediately. Differential analysis requires multiple captures or suitable process instances.

### Optional integrations

| Capability | Install |
|---|---|
| Full memory images, Linux profile reconstruction, and Volatility 3 plugins | `pip install "memdiver[image]"` |
| Live capture with MemSlicer and Frida tools | `pip install "memdiver[capture]"` |
| Marimo sandbox and case notebooks | `pip install "memdiver[marimo]"` |
| Agent chat in the web UI | `pip install "memdiver[agent]"` |
| Disassembly | `pip install "memdiver[disasm]"` |
| Marimo, Volatility 3, disassembly, and agent chat together | `pip install "memdiver[all]"` |

Install `capture` and `marimo` in separate environments because their WebSocket dependencies conflict. The `all` extra contains Marimo and does not include `capture` or `image`.

Some features also need native tools: the LLDB capture backend requires an operating-system installation of LLDB, and ML-KEM/hybrid `.msl` encryption requires a compatible native liboqs library. If one is already installed, no first-use build is needed. Otherwise the Python binding can download and build it using Git, CMake, and a C compiler.

[Choose a quickstart →](https://memoryslice.github.io/MemDiver/quickstart/index.html)

## Recover a key from sample dumps

The repository includes two process slices from separate gocryptfs sessions, each with a different master key, and a corresponding encrypted sample for each session. This example searches for the first session's key without supplying its value.

The samples are included in the repository, so clone it before running the example:

```bash
pip install "memdiver[vol]"
git clone --depth 1 https://github.com/MemorySlice/MemDiver.git
cd MemDiver

gunzip -k samples/gocryptfs_aes.msl.gz samples/gocryptfs_xchacha.msl.gz

memdiver pipeline run \
    samples/gocryptfs_aes.msl samples/gocryptfs_xchacha.msl \
    --oracle-kind gocryptfs-gcm \
    --oracle-sample samples/gocryptfs_aes.oracle \
    --output-dir run -o run.json
```

The documented sample run finds **two copies of the AES session's master key** and writes a generated plugin to `run/emit_plugin/memdiver_plugin.py`. Its report records the recovered locations and the verification results.

With these two dumps, candidate reduction uses entropy. **Three or more dumps enable the variance filter.** Under the default `--template auto`, this example also produces a plugin that verifies its own findings. For other inputs, oracle availability and the number of captures containing a key determine which template can be emitted.

The [sample walkthrough](https://github.com/MemorySlice/MemDiver/blob/main/samples/README.md) shows the expected output, how to run a synthesized plugin, and further examples using SSH, WireGuard, and altered or encrypted slices. All keys in the bundled examples are public test keys.

## From memory bytes to verified keys

MemDiver supports both exploratory analysis and repeatable extraction:

1. **Inspect the captures.** Examine regions, heap allocations, strings, and known values.
2. **Reduce the search.** Compare captures or process instances and rank candidate regions using differential, entropy, and allocator information.
3. **Verify candidates.** Apply a check appropriate to the target, such as authenticating a captured record, matching a stored key digest, or reproducing derived cryptographic state.
4. **Build and evaluate an extractor.** Generate a Volatility 3 plugin from supported findings and test it on captures that were not used to learn its patterns.

The verification check is called an **oracle**. Depending on the workflow, its evidence may come from an external artifact or from the memory capture itself. An entropy score or a matching byte pattern identifies a candidate; verification requires a further check.

The result should be interpreted with that check in mind. For example, an AES key schedule can establish consistency with a key without establishing which file or connection used it. The [plugin output guide](https://github.com/MemorySlice/MemDiver/blob/main/vol3plugins/README.md#output-format) explains the reported verification states.

### Comparing heap objects across runs

Heap objects can move when a program restarts. MemDiver provides methods that pair allocator blocks across captures before comparing their contents.

| Method | Comparison |
|---|---|
| `positional` | Bytes aligned by module, virtual address, or file offset |
| `scudo` | Allocator blocks in supported Android Scudo captures |
| `windows_heap` | Allocator blocks in supported Windows NT and segment heaps |
| `go_heap` | Slots in supported Go heaps |
| `auto` | Selects a method from the available capture metadata |

```bash
memdiver pipeline suggest-method run_*/memslicer.msl
```

See [heap-aware reduction](https://memoryslice.github.io/MemDiver/heap_reduction/index.html) for capture requirements, method selection, and examples.

### Verify TLS secrets against captured traffic

The built-in TLS oracle derives record keys from candidate secrets and checks whether they authenticate and decrypt captured records.

```bash
memdiver inspect-pcap traffic.pcap

# Example for a session with a 32-byte TLS 1.3 traffic secret.
# candidates.json is the output of the search-reduction stage.
memdiver brute-force \
    --candidates candidates.json --dump reference.msl \
    --pcap traffic.pcap --key-sizes 32 -o hits.json
```

Choose the candidate length for the session secret being recovered. Confirmed secrets can be exported as an NSS key log for Wireshark. See the [packet-capture oracle guide](https://github.com/MemorySlice/MemDiver/blob/main/docs/oracle/pcap_oracle.md) and [key-log export guide](https://github.com/MemorySlice/MemDiver/blob/main/docs/user_guide/keylog_export.md) for supported sessions and the export format.

## Full memory images

With `memdiver[image]`, you can move between a full image and the processes it contains. The workspace supports physical, kernel, and process views, Volatility 3 plugin runs, and extraction of individual processes as `.msl` captures.

A case keeps plugin results, annotations, extracted captures, and profile drafts together. Plugin results can be queried as tables, and suitable instances of the same program can be compared within a single image.

```bash
memdiver case init demo
memdiver image probe memory.lime --banners
memdiver image open memory.lime --view kernel --case demo
```

The last command reports the path of the created `.mdview`. Use that path to run plugins or continue in the web UI. Linux kernel views require a matching symbol table; MemDiver can use an existing ISF or try to reconstruct one through [pakunoda](https://github.com/monkeywave/pakunoda).

[Memory-image walkthrough →](https://memoryslice.github.io/MemDiver/quickstart/image.html)

## Volatility 3 plugins

MemDiver includes plugins for extracting keys, examining process relationships, and working with Memory Slice captures. Input support varies by plugin: Linux kernel plugins operate on Linux images, while the supported process plugins also accept Windows x64 images and `.msl` captures.

| Area | Examples |
|---|---|
| Encrypted storage | dm-crypt, LUKS, VeraCrypt, fscrypt, eCryptfs, and gocryptfs keys |
| Network encryption | SSH session keys and kernel or userspace WireGuard keys |
| Key structures | AES key schedules, ChaCha20 state, and OpenSSH shielded private keys |
| Process analysis | Page sharing, sibling-process comparison, modified private code pages, and process extraction |
| Memory Slice | Capture metadata, memory maps, modules, threads, and integrity checks |

```bash
pip install "memdiver[image]"
vol -p "$(memdiver vol3 plugin-dir)" -h
```

**Plugin synthesis** extends this workflow to supported applications without a dedicated extractor. `memdiver vol3 synthesize` starts from known keys and their captures. `memdiver pipeline run` can first discover a key through candidate reduction and oracle verification.

Generated plugins use learned byte patterns or pointer paths to locate candidates in subsequent captures. When a verifying template is available, the plugin also checks those candidates with an included oracle. An anchor-only plugin reports its matches as unverified.

See the [plugin guide](https://github.com/MemorySlice/MemDiver/blob/main/vol3plugins/README.md) for targets, commands, verification states, and limitations, and the [synthesis guide](https://github.com/MemorySlice/MemDiver/blob/main/docs/vol3/SYNTHESIS.md) for generated plugins.

## Automation and research

### Command line

Use individual commands for batch analysis and larger workflows:

```bash
# Inspect the heap of a capture.
memdiver heap summary capture.msl

# Find every occurrence of a known public demo key.
memdiver locate-key samples/gocryptfs_aes.msl \
    --key-hex ee2813d66ee64fd0a1eb7b2efa58b92f5315fd27e6017d81693e552bf57859a2 \
    -o locations.json

# See available options.
memdiver --help
memdiver pipeline run --help
```

[CLI reference →](https://memoryslice.github.io/MemDiver/user_guide/cli_reference.html)

### MCP

Start the MCP server with `memdiver mcp`. For clients that accept an `mcpServers` configuration:

```json
{
  "mcpServers": {
    "memdiver": {
      "command": "memdiver",
      "args": ["mcp"]
    }
  }
}
```

See the [MCP quickstart](https://memoryslice.github.io/MemDiver/quickstart/mcp.html) for client setup and available workflows. The optional [agent chat panel](https://github.com/MemorySlice/MemDiver/blob/main/docs/user_guide/agent_chat.md) brings assistant-driven analysis into the web UI.

### Python

```python
from pathlib import Path
import memdiver

with memdiver.open_dump(Path("capture.msl")) as dump:
    print(dump.format_name, dump.size)
    print(dump.find_all(b"BEGIN PRIVATE KEY"))
```

Use `memdiver.services` for structured analysis results. See the [library quickstart](https://memoryslice.github.io/MemDiver/quickstart/library.html).

### Notebooks

Install `memdiver[marimo]` and run `memdiver marimo` to open the optional Marimo research sandbox. The existing `memdiver ui` command is an alias.

## Memory Slice format

MemDiver reads and writes **Memory Slice (`.msl`)**, an open format for process memory and associated metadata. It records memory regions, modules, threads, and page states, with a BLAKE3 or SHA-256 integrity chain and optional compression and encryption.

Raw dumps, ELF cores, Minidumps, and supported debugger dumps can be converted with `memdiver import`. The format is specified separately so other tools can implement it without depending on MemDiver.

- [Memory Slice specification and conformance fixtures](https://github.com/MemorySlice/memslice-spec)
- [Format summary used by MemDiver](https://github.com/MemorySlice/MemDiver/blob/main/docs/file_formats/msl_v1_1_0.md)

## Requirements and limitations

- **Capture quality matters.** A method can search only the bytes that were captured. Heap analysis and structure-based plugins also need the relevant allocator or runtime metadata.
- **Differential analysis needs suitable inputs.** Two dumps support the entropy fallback; variance filtering needs at least three (see [how many dumps you need](https://github.com/MemorySlice/MemDiver/blob/main/docs/vol3/POINTER_PATHS.md#how-many-dumps-you-need)). Comparing unrelated layouts can invalidate the comparison.
- **Plugin verification depends on evidence.** Emitting a verifying plugin from the pipeline requires a supported built-in format oracle and at least two captures containing a key. When verification cannot be established, `--template auto` falls back to an anchor-only plugin.
- **Heap methods have different controls.** They do not build positional consensus, so positional N-sweep, escalation, and region filters do not apply. Automatic selection uses `positional` for encrypted captures.
- **Some sample slices are deliberately partial.** The bundled gocryptfs slices contain only the heap and omit the runtime metadata required by `memdiver.gocryptfs.GocryptfsKeys`. Use the synthesized plugin demonstrated in the sample guide.
- **Volatility compatibility is tested on specific releases.** The documented validation covers Volatility 3 2.27.0 and 2.28.2. Consult the plugin guide for platform and target restrictions.

The web service binds to localhost by default. Set `MEMDIVER_API_TOKEN` to require authentication. Binding to a non-localhost address requires a token unless explicitly overridden. See [configuration](https://memoryslice.github.io/MemDiver/user_guide/configuration.html) for deployment settings.

## Documentation

| Topic | Guide |
|---|---|
| Start here | [Full documentation](https://memoryslice.github.io/MemDiver/) · [Quickstarts](https://memoryslice.github.io/MemDiver/quickstart/index.html) |
| Interactive workspace | [Web UI tour](https://memoryslice.github.io/MemDiver/user_guide/web_ui_tour.html) |
| Known-key analysis | [Locating a known key](https://memoryslice.github.io/MemDiver/user_guide/locate_key.html) |
| Plugins and synthesis | [Plugin guide](https://github.com/MemorySlice/MemDiver/blob/main/vol3plugins/README.md) · [Synthesis](https://github.com/MemorySlice/MemDiver/blob/main/docs/vol3/SYNTHESIS.md) |
| Reproduce the examples | [Bundled samples](https://github.com/MemorySlice/MemDiver/blob/main/samples/README.md) · [Full validation](https://github.com/MemorySlice/MemDiver/blob/main/vol3plugins/VALIDATION.md) |
| Understand the implementation | [Architecture](https://memoryslice.github.io/MemDiver/architecture/index.html) · [Algorithms](https://memoryslice.github.io/MemDiver/algorithms/index.html) |
| Follow development | [Changelog](https://github.com/MemorySlice/MemDiver/blob/main/CHANGELOG.md) · [Issues](https://github.com/MemorySlice/MemDiver/issues) |

## Contributing

Contributions to analysis methods, format support, verification oracles, documentation, and validation are welcome. See the [contributor guide](https://memoryslice.github.io/MemDiver/contributing/index.html) for setup and extension points.

Volatility 3 and pakunoda are separate projects used through optional integrations.

<details>
<summary>Release process for maintainers</summary>

1. Bump `version` in `pyproject.toml` and move the `[Unreleased]` changelog entries under the new version.
2. Tag `vX.Y.Z` and push the tag.
3. `.github/workflows/publish.yml` builds the React bundle and wheel, then publishes to PyPI through OIDC trusted publishing. A manual `gh workflow run publish.yml` publishes to TestPyPI.
4. `.github/workflows/docs.yml` builds and deploys the documentation.

</details>

## Citation

If you use MemDiver or the Memory Slice format in your research, please cite the accompanying paper:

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

GitHub's **Cite this repository** button uses [CITATION.cff](https://github.com/MemorySlice/MemDiver/blob/main/CITATION.cff).

## License

Apache License 2.0. See [LICENSE](https://github.com/MemorySlice/MemDiver/blob/main/LICENSE).
