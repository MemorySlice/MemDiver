# Library quickstart

Use the `memdiver` Python package to open dumps, convert and read Memory
Slice containers, and run analysis.

Use `memdiver.services` for structured analysis results. The CLI, Web API,
and MCP server call many of the same services. The top-level package exports
the most common operations. See
[Structured services](#structured-services-full-feature-parity).

```bash
pip install memdiver
```

The base installation includes the library, CLI, Web backend, and MCP server.
Install `memdiver[marimo]` to use the Marimo sandbox or case explorer.

```python
import memdiver
print(memdiver.__version__)
print(memdiver.__all__)   # the supported public surface
```

:::{note}
Use `memdiver.__all__` and `memdiver.services.__all__` to find the supported
entry points. Internal modules such as `memdiver.engine` can change between
releases.
:::

## Open a dump

`open_dump()` auto-detects the format (raw / ELF core / gdb-raw / lldb-raw / `.msl`) and
returns a context-managed `DumpSource`. Key material transparently decrypts an encrypted
`.msl` (spec §10) and is ignored for other formats.

```python
from pathlib import Path
import memdiver

with memdiver.open_dump(Path("capture.msl")) as src:
    print(src.format_name, src.size)
    chunk = src.read_range(0x1000, 256)          # bytes at a memory offset
    hits = src.find_all(b"BEGIN PRIVATE KEY")    # list of offsets

# Encrypted container — key / passphrase / kem_private_key are bytes:
with memdiver.open_dump(Path("secret.msl"), passphrase=b"hunter2") as src:
    data = src.read_all()
```

Pass `view` to `read_range()`, `read_all()`, or `find_all()` to choose a byte
view supported by the source. For example, `raw` means file bytes and
`vas` means the flattened captured-memory view. Use `size_for(view)` to
get the size of a specific view. The `size` property reports the default
view's size.

## Import a raw dump into `.msl`

```python
from pathlib import Path
import memdiver

result = memdiver.import_dump(Path("core.1234"), Path("capture.msl"), pid=1234)
print(result)   # ImportResult

# Format-specific entry points are also exported:
# memdiver.import_elf_core, memdiver.import_minidump, memdiver.import_run_directory
```

Need to sniff a format without importing? `detect_format(head_bytes)` returns the detected
format name:

```python
import memdiver
fmt = memdiver.detect_format(open("core.1234", "rb").read(512))
```

## Parse an `.msl` container directly

`MslReader` is a memory-mapped, context-managed parser exposing structured collectors:

```python
from pathlib import Path
import memdiver

with memdiver.MslReader(Path("capture.msl")) as reader:
    header  = reader.file_header
    modules = reader.collect_modules()
    procs   = reader.collect_processes()
    hints   = reader.collect_key_hints()
    for hdr, payload in reader.iter_blocks():
        ...
```

Read minidumps directly (no `.msl` conversion) with `MinidumpReader`, and write containers
with `MslWriter`.

## Run auto-floor analysis

`run_auto_floor()` computes the ground-truth-free variance-floor verdict. It needs a
precomputed variance array, the reference dump bytes, the number of dumps, and an oracle
callback (see `memdiver.AutoFloorResult` for the return shape):

```python
import memdiver
result = memdiver.run_auto_floor(variance, reference_data, num_dumps, oracle)
print(result)   # AutoFloorResult
```

`run_auto_floor` is the low-level primitive for when you already hold a variance array and
an oracle. For the full end-to-end orchestration (consensus/variance construction,
candidate reduction, oracle wiring) — the same compute the CLI's `auto-floor` subcommand
runs — call the `memdiver.services.auto_floor` producer described next.

(structured-services-full-feature-parity)=
## Structured services

Every MemDiver capability is backed by one **producer** function shared by all surfaces.
Call a shared service through `memdiver.services`. The top-level package
also exports common services such as `memdiver.session_info_result`.

The `*_result` producers return a `ServiceResult`: a `payload` plus a `status` block that
records key/decrypt state, so an encrypted-but-locked dump is reported explicitly instead
of masquerading as an empty result. Hard errors raise a `memdiver.CapabilityError`
subclass rather than returning an `{"error": ...}` dict.

```python
import memdiver

# The inspect / xref / dataset producers take a ToolSession (it caches
# dataset scans across calls); pipeline / verify / experiment are keyword-only.
session = memdiver.ToolSession()

result = memdiver.session_info_result(session, "capture.msl")
# equivalently: memdiver.services.session_info_result(session, "capture.msl")

if result.status.key.decrypted:
    print(result.payload["region_count"])   # the data
else:
    # Encrypted dump we could not open — surfaced, not silently empty.
    print(result.status.key.hint)            # neutral, surface-agnostic hint

# Encrypted container: pass key material just like the CLI flags do.
locked = memdiver.session_info_result(session, "secret.msl", passphrase="hunter2")
```

Handling hard errors:

```python
import memdiver

session = memdiver.ToolSession()
try:
    memdiver.entropy_result(session, "/does/not/exist.dump")
except memdiver.CapabilityError as exc:
    print(exc.category, exc)   # single typed error funnel across all surfaces
```

The pipeline / verify / experiment producers are keyword-only and return their native
payloads (JSON-able dicts / written-artefact paths):

```python
import memdiver

report = memdiver.consensus(dump_paths=["a.msl", "b.msl"], output_dir="out/")
sweep  = memdiver.n_sweep(source_paths=["a.msl", "b.msl"], oracle_path="oracle.py",
                          output_dir="out/", n_values=[1, 2])
```

`memdiver.services.__all__` lists every producer available on the library surface.

## Dependency notes

The base installation includes the format readers, container codecs,
cryptography, analysis dependencies, Web backend, and MCP server.
Image profiling and disassembly require optional dependencies. See the
[installation table](index.md#install) for the extras.
