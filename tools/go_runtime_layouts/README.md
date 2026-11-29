# Go runtime layouts

MemDiver parses Go heaps without symbols. The parser uses the
`runtime.mspan` layout, size classes, and runtime constants for each supported
release. This tool reads those values from compiled Go binaries and writes
`heap/allocators/golang_layouts_data.py`, which
`heap/allocators/golang_profiles.py` turns into the parser's version profiles.

This is a developer tool. It is not part of the wheel or the sdist.

## Add a new Go version

Install the toolchain any way you like (`go` on PATH, `~/sdk/go1.X.Y` from
golang.org/dl, `GOTOOLCHAIN=go1.X.Y go version`, or pass `--toolchain DIR`),
then run:

```sh
python tools/go_runtime_layouts/generate.py
```

To let the script fetch the toolchain itself (this uses the network; it never
downloads anything without this flag):

```sh
python tools/go_runtime_layouts/generate.py --download go1.27.0
```

Then run `pytest tests/test_go_runtime_layouts.py tests/test_heap_golang.py`.
If the new release changes a field the parser reads, it becomes its own
profile automatically. If it changes a span-geometry constant (inline mark
bits, malloc-header threshold), `golang_profiles.py` raises a `ValueError`
naming the release, because then the geometry rule has to change too.

## What happens

1. **Discovery.** Toolchains are taken from `go` on PATH, `~/sdk/go1.*`, the
   `GOTOOLCHAIN` cache (`$GOMODCACHE/golang.org/toolchain@v0.0.1-go1.*`) and
   `--toolchain`. Only the newest patch of each minor release is used, from
   go1.18 up (`--min-minor`).
2. **Build.** For each toolchain and each GOARCH (`--arch`, default `amd64` and
   `arm64`), a small program is cross-compiled with
   `CGO_ENABLED=0 GOOS=linux GOTOOLCHAIN=local`. DWARF is kept (no `-s -w`).
3. **Extract.** `dump_layout.go` (standard library only, built with the newest
   toolchain found) reads the binary and prints JSON:
   - `go_version` (from build info), `goos`, `goarch`, pointer size, byte order,
     and the binary's `GOEXPERIMENT` setting;
   - the size and every field (name, offset, size, type) of `runtime.mspan`,
     `runtime.heapArena`, `runtime.mheap`, `runtime.gcBits`,
     `runtime.mSpanStateBox`, `runtime.mSpanList` and
     `runtime.spanInlineMarkBits` (each only when present), and the type
     metadata the Go type reader uses: `runtime.moduledata`, `runtime.bitvector`,
     the `_type` / `itab` / struct type / struct field / pointer type records
     (`runtime.*` up to the release that moved them to `internal/abi.*`);
   - `pclntab_magic`, the first word of `.gopclntab` (`runtime.pcHeader.magic`),
     which `heap/allocators/golang_moduledata.py` matches in memory;
   - `class_to_size` and `class_to_allocnpages`, read from the bytes of the
     symbol (`runtime.class_to_*` up to 1.24,
     `internal/runtime/gc.SizeClassTo*` from 1.25);
   - constants from DWARF (`page_size`, `num_size_classes`, `max_small_size`,
     `heap_arena_bytes`, `min_size_for_malloc_header`, `malloc_header_size`,
     the span-state values, and others), with a GOROOT source fallback.
     `constant_sources` records where each value came from;
   - the 64-bit arena-hint rule for that GOOS/GOARCH, taken from the hint
     `switch` in GOROOT `runtime/malloc.go` (`i<<40 | 0x00c0<<32` on amd64,
     `i<<40 | 0x0040<<32` on arm64);
   - `experiments`: `greenteagc` (a non-empty `spanInlineMarkBits`),
     `allocheaders` (`minSizeForMallocHeader` exists) and `randomizedheapbase`
     (the toolchain's `internal/buildcfg` baseline, adjusted by the
     binary's `GOEXPERIMENT`).
4. **Write.** The records are merged into one sorted, deterministic Python
   literal, keyed `go1.X.Y/GOARCH`. The header lists the toolchains and a
   SHA-256 of the content. The output is a `.py` module on purpose: the repo
   ignores `*.json`.

You can run the extractor by hand:

```sh
go run tools/go_runtime_layouts/dump_layout.go -goroot "$(go env GOROOT)" ./some-go-binary
```

## Drift detection

- `tests/test_go_runtime_layouts.py` always checks the committed module: the
  content hash, every field the parser reads, the class tables (68 classes,
  monotone, `npages * 8192 >= size`), and the constants against the parser's
  own. It also checks that the data reproduces the offsets that were once
  hand-typed, and that validation picks the right profile for a synthetic heap
  of every family.
- With `MEMDIVER_GO_TOOLCHAINS=1` and `go` on PATH, the same test file
  regenerates the module into a temporary directory and asserts that it is
  byte-identical to the committed one. It fails when a toolchain produces
  different layouts, and also when a different set of toolchains is installed
  (the message says which).
- `generate.py --check` does the same without writing anything: it exits 1 if
  the output would change.
