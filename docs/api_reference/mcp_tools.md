# MCP tool reference

This page lists every tool of the MemDiver MCP server, one table per tool family.
The families and their order are the same as in `mcp_server/tool_families/`.
For the server start, the client setup, the prompts and the resources, see the [MCP server hub](../user_guide/mcp_reference.md).

Each tool has an input schema. Your MCP client shows it in the tool picker or in the `tools/list` result.
Many tools use the same analysis services as the CLI and the Web API.

## Shared conventions

### Error body

A tool that fails returns a JSON error object, not an MCP protocol error.
A read-sandbox denial ([](../user_guide/sandbox.md)) uses the same structured shape:

```text
{"error": "<message>", "code": "<machine code or null>", "category": "<NOT_FOUND | INVALID_INPUT | PRECONDITION | ...>"}
```

An error that carries context adds it under `details`.

The original inspect tools are an exception (`read_hex`, `read_hex_raw`, `get_entropy`, `analyze_region`, `extract_strings`, `detect_format`, `get_session_info`, `vas_regions`, `get_processes`, `get_modules`, `get_handles`, `get_connections`, `get_module_index`, `get_import_provenance`, `get_blocks`, `resolve_va`, `search_bytes`, `get_page_states`, `get_cross_references`, `identify_structure`).
For compatibility, they keep the older flat body: `{"error": "<message>"}`, with `code` when the error has one.
Any details (such as `offset` and `file_size`) are merged in at the top level.

A locked encrypted dump is not an error. It returns `{"error": "<hint>", "tag_status": "<status>"}`.
Every one of these bodies has an `"error"` key, so a client can detect all of them in the same way.

### Region filter (`region_filter`)

These tools take an optional `region_filter`: `consensus`, `aligned_window`, `consensus_regions`, `analyze_candidates`, `n_sweep`, `experiment`, `read_hex` and `read_hex_raw`.
The value is a comma list of region categories (for example `"heap,stack"`), or `"all"` for no filter.
The categories are the same as for the `region_types` parameter of `import_raw_dump`.

The filter applies to `.msl` inputs only. It is a view filter and does not change the file.
The tool reads each dump as if only the selected regions exist.
Thus offsets are filtered-view offsets, and the result records `region_filter`.

If you do not supply a value, the session filter applies. By default, the session has no filter.
Set the session filter with `set_region_filter` and read it with `get_region_filter`.
An explicit value, `"all"` included, always replaces the session filter.

The downstream stages `search_reduce`, `brute_force`, `auto_floor` and `emit_plugin` also take `region_filter`.
Without a value, they use the filter that the upstream stage recorded in its artifact.
The artifact is `consensus.json`, `candidates.json` or `hits.json`.
Thus the offsets stay consistent across the chain.

Supply a value only to replace that filter, or `"all"` to clear it.
`aligned_window` and `consensus_regions` always use the filter that the consensus build recorded.
The tool rejects an unknown category name as invalid input.

### Memory budget (`force_memory`)

These tools build a consensus over every input dump: `analyze_library`, `analyze_candidates`, `consensus`, `aligned_window`, `consensus_regions`, `export_pattern` and `experiment`.
Before the build, the tool compares the estimated peak memory with a memory budget.
The budget is a safety fraction of the available host memory. `MEMDIVER_MEMORY_BUDGET_MB` sets a cap when it is set.
When the estimate is larger than the budget, the tool does no work and returns a structured error:

```text
{"error": "<estimate vs budget and suggestions>", "code": "memory_budget_exceeded",
 "category": "PRECONDITION", "estimate_bytes": <int>, "budget_bytes": <int>,
 "details": {"estimate_bytes": ..., "budget_bytes": ..., "operation": ..., "breakdown": ..., "source": ...}}
```

Every one of these tools takes `force_memory: bool = False`.
The safe fix is fewer dumps, smaller dumps or a `region_filter`.
A new call with `force_memory=true` runs the build anyway and logs a warning.

### Heap awareness (`allocator`, `heap_policy`)

`consensus`, `aligned_window`, `consensus_regions`, `analyze_candidates` and `locate_key` take `allocator: str = "auto"`.
The allocator labels the heap role of each byte. The analysis does not change the input.

| Value | Effect |
|---|---|
| `auto` | Detect the allocator. |
| A [registered allocator name](../heap/index.md#allocator-internals) | Use the parser of that allocator. |
| `off` | Turn heap analysis off. |

`consensus` reports the result under `heap` and writes `heap_roles.npz` beside `variance.npy`.
`aligned_window` returns `heap_roles`. Each `locate_key` hit gets a `heap` entry that names its block.
A hit in a `free`, `cached` or `quarantined` block is a residual copy.

`analyze_candidates` and `search_reduce` also take `heap_policy: str = "annotate"`:

| Value | Effect |
|---|---|
| `"annotate"` (default) | Each region gets a `heap` entry (`chunk`, `residual`, `role_counts`). The ranking does not change. |
| `"mask"` | Remove allocator metadata (block headers, free-list links) from the candidates before the reduction. `stages.heap_masked` gives the number of bytes removed. Without a heap annotation, the tool returns a PRECONDITION error. |
| `"user_data"` | Keep only bytes inside block user data (live or freed payload). Freed slots stay and get a flag. `stages.heap_outside_user_data` gives the number of bytes removed. The allocator must have validated user-data roles: `ptmalloc2`, `golang`, `cpython`, `segment_heap` or `nt_heap`. |
| `"off"` | Turn heap analysis off. |

`search_reduce` reads the heap roles from the `heap_roles.npz` file that `consensus` wrote beside the variance file.

## Dataset and session

Module `dataset`, 6 tools.

| Tool | Purpose |
|---|---|
| `scan_dataset` | List the libraries and phases under a dataset root. |
| `list_phases` | List the canonical phases of one library directory. |
| `list_protocols` | List the supported protocols (TLS12, TLS13, SSH2, ...). |
| `set_region_filter` | Set the default `region_filter` of the session (for example `"heap,stack"`). `"all"` or no value clears it. Returns the normalized `region_filter` (`null` = every region) and `active`. An unknown category is invalid input. |
| `get_region_filter` | Return the current `region_filter` of the session and `active`. |
| `analyze_library` | Run the selected algorithms on the run set of one library. |

## Dump inspection

Module `dump_inspect`, 9 tools.

| Tool | Purpose |
|---|---|
| `read_hex` | Show a byte range as a hex dump. |
| `get_entropy` | Shannon entropy profile with a configurable window and threshold. |
| `analyze_region` | Examine one offset: byte value, local entropy band, strings. |
| `extract_strings` | Extract ASCII and UTF-8 strings. |
| `get_session_info` | MSL session metadata (PID, module list, connection table). |
| `vas_regions` | List the VAS region layout of each dump from an MSL file. |
| `get_processes` | List the processes in an MSL file (pid, ppid, uid, exe, cmdline). |
| `get_modules` | List the loaded modules in an MSL file (path, base_addr, size, version). |
| `get_handles` | List the open handles and file descriptors in an MSL file (pid, fd, type, path). |

## Heap analysis

Module `heap`, 6 tools. For the parser coverage, see [Allocator internals](../heap/index.md#allocator-internals).

Every tool takes `allocator` (`"auto"` detects it). The tools work on `.msl` files and on raw dumps.
An encrypted `.msl` file needs key material.
`base_va` places a flat raw dump that has no `.maps` sidecar.

`heap_summary`, `heap_chunks`, `heap_chunk_at`, `heap_free_lists` and `heap_roles` also take `regions` (parse only these mappings) and `max_chunks` (the walk limit).
Bad input returns the structured error body. Examples are an unknown allocator, state or view, or a VA window together with an offset window.

| Tool | Purpose |
|---|---|
| `heap_detect` | Rank the allocator candidates with their evidence and the detected platform. Start here. |
| `heap_summary` | Overview of the full heap: regions, block counts and bytes per state, size histogram, bytes per role (`chunk_header`, `user_data`, `free_link`, `free_data`, `allocator_meta`, `top`, `slack`), coverage, diagnostics. |
| `heap_chunks` | One page of the block table. Filter by `state`, by `min_size`/`max_size`, and by a `va_start`/`va_end` window or an `offset`/`length` window in `view` (`vas`, `raw` or `va`). Rows carry `view_offset`. |
| `heap_chunk_at` | The block that contains a `va` (or an `offset` in `view`), the role of that byte, the offsets in the block and in the user data, and the neighbor blocks. |
| `heap_free_lists` | The walked free lists (tcache, fastbins, ...), optionally of one `kind`, with `cycle` and `corrupt` flags. |
| `heap_roles` | Byte-role runs of an `offset`/`length` window in `view` (`vas`, `raw` or `va`, `length` max 1 MiB). Returns `runs` of `{offset, length, role}` in view offsets (sorted, not overlapping, merged), `chunk_starts` in the window, and the `partial`/`heuristic` flags of the allocator. Bytes in no block are not in the runs. |

## Annotations

Module `annotations`, 4 tools. An annotation records a conclusion about a capture. The record is append-only.

| Tool | Purpose |
|---|---|
| `annotations_list` | Show the conclusions about a capture (its analysis record). |
| `annotations_add` | Record a conclusion about a capture. The tool never edits the history. |
| `annotations_supersede` | Correct an entry: append a replacement that supersedes `entry_id`. |
| `annotations_retract` | Withdraw an entry. The tool appends a retraction and deletes nothing. |

## Case data lake

Module `case`, 7 tools. A case directory holds the tabular results as Parquet tables, with a versioned annotation record beside them.
You can query the tables with read-only SQL.
The resource `memdiver://case/{case_dir}/schema` also serves the schema (URL-encode the directory).

| Tool | Purpose |
|---|---|
| `case_init` | Create or open a case. A bare name means `~/.memdiver/cases/<name>`. |
| `case_status` | Manifest, tables (runs, row counts) and annotation captures. |
| `case_manifest` | Inventory of a case: views, images (exists, size), `.msl` captures, annotations, ISF drafts and exports, plugins, tables. |
| `case_schema` | Columns, types, location mappings, runs and rows per table. |
| `case_query` | One read-only SELECT (DuckDB SQL), with `?` bindings through `params`. The result has at most `limit` rows (default 200). |
| `context_at` | All items that contain a `location` (table rows and current annotations, outermost first). With `dump_path`, also the read coverage. |
| `case_export` | Export a dump (`.mdview` view or `.msl`) into case tables: view regions, MSL regions, page states, heap blocks. `what` selects the tables (default `auto`). The tool skips the heap when it finds no allocator. |

## Key finders and YARA rules

Module `keyfinders_yara`, 8 tools.

| Tool | Purpose |
|---|---|
| `keyfinders_list` | The key finders (key recognizers that use the key structure), with the `params` that each one reads. |
| `keyfinders_scan` | Scan the captured bytes of a dump (`.msl`, `.mdview`, raw) with key finders (default `aes_schedule`). Rows carry `addr`, `space`, `location`, heap and region context, `coverage`, `truncated` and `candidates` (the input for `verify` or `brute_force`). With `case_dir`, the tool files the `key_hits` table and `key_hit` annotations. |
| `yara_check` | Compile a YARA rule without a scan. Returns `valid`, `rule_names` and `errors: [{line, message}]`. A rule that does not compile is an answer, not an error. |
| `yara_scan_dump` | Scan the captured bytes of one dump (`.msl`, `.mdview`, raw) with a YARA rule, optionally in a `view`/`offset`/`length` window. Rows carry `addr`, `space` and `va`. `coverage` and `truncated` qualify them. The scan never reads across a capture gap. |
| `yara_rule_list` | List the stored YARA rules of the user library and, with `case_dir`, of the case. Each row has `scope`, `version`, `compiles`, `modified_externally` and `shadows` (a case rule that hides a library rule). A rule that cannot be read is a row with `error`. A missing `case_dir` sets `case_error` and keeps the library rows. |
| `yara_rule_get` | One stored YARA rule with its source. `scope` is `library`, `case` or `auto`. With `auto` (the default), the case rule wins over the library rule when you supply `case_dir`. |
| `yara_rule_put` | Store a YARA rule by `name` in `scope` (`library`, or `case` with `case_dir`). Without `scope`, the tool uses `case` when you supply `case_dir`, else `library`. The tool compiles the rule. It saves a draft that does not compile and flags it. The previous version goes to the history. After that, `yara_check` and `yara_scan_dump` accept `rule_name` (and `case_dir`) in place of `rule_source`. |
| `yara_rule_delete` | Remove a stored YARA rule from the named scope only. The default scope is the same as for `yara_rule_put`. A rule that is only in the other scope gives "not found". The tool archives the last source to the history. |

## ISF profile workbench

Module `isf`, 13 tools. See [](../user_guide/isf_workbench.md).

| Tool | Purpose |
|---|---|
| `isf_probe` | Run one pakunoda probe on a full image (`viability`, `banner`, `vmcoreinfo`, ...). |
| `code_evidence` | Decode which struct fields a kernel function touches. |
| `isf_draft_create` | Create an empty draft for a capture. |
| `isf_draft_list` | List the drafts. |
| `isf_draft_get` | Read a materialized summary of a draft. |
| `isf_draft_set` | Do one draft operation. `op` is symbol, struct, field, base_type, enum or remove. |
| `isf_draft_import` | Import an ISF JSON file (or part of it) into the draft. The tool records its sha256. |
| `isf_draft_retract` | Retract an entry. |
| `isf_draft_versions` | Read the version history. |
| `isf_draft_diff` | Compare the draft with an older version or with an ISF file. |
| `isf_draft_validate` | Validate the draft as an ISF document and report the readiness for each plugin. |
| `isf_draft_export` | Write the draft (at `version`) as an ISF file. Returns path, size and sha256. |
| `isf_try` | Try a draft or an ISF file on the image, with a comparison to the ground truth. |

## Code, strings and detector fixtures

Module `code_strings`, 6 tools.

| Tool | Purpose |
|---|---|
| `disasm` | Disassemble `length` bytes at `address` of a dump. Captured areas only. |
| `detector_fixtures_run` | Run the fixtures of a detector (positive controls and decoys). The verdict is `pass`, `fail` or `indeterminate`. No fixtures gives `indeterminate`, never `pass`. `artifact_kind` is `keyfinder` (a finder name, `aes_schedule` ships synthetic AES-schedule fixtures) or `yara` (a rule source). `case_dir` adds the stored fixtures and stores `last_verdict`. |
| `detector_fixtures_add` | Store a fixture in a case: the finder or YARA rule name, a sample (`hex`, `base64` or a fully captured `dump_path` range) and `expect`. `expect` is `matches` with offsets relative to the sample, or `no_match` for a decoy. |
| `detector_fixtures_list` | The bundled and stored detector fixtures with their `last_verdict`. |
| `detector_fixtures_remove` | Retire a stored fixture. The tool archives it under `history/`. |
| `strings_table` | The printable strings of the captured bytes of a dump, one row each (`ascii`, `utf-8`, `utf16le`). Rows carry `addr`, `space`, `location`, `encoding`, `value`, `iocs` badges and `region`. A string never crosses a capture gap. `truncated` and `coverage` are always present. With `case_dir`, the tool files the `strings` table (then use `vol3_query` with `saved="strings_iocs"`). |

## Memory images

Module `image`, 8 tools.
These tools give full-image views of a memory image (LiME, ELF core, ...) through Volatility 3.
They need the `image` extra (`pip install "memdiver[image]"`).
A view is a small `.mdview` descriptor file that opens like any dump.

The MCP server has no job queue. Thus slow steps (image hashing, pakunoda) block the call.
The REST API runs these steps as tasks.

Pakunoda is a separate third-party tool, not part of MemDiver. MemDiver uses it optionally.
It installs only with the `image` extra, MemDiver imports it only when necessary, and the MemDiver wheel does not include it.
Without pakunoda, the features that use it report that it is not installed.

| Tool | Purpose |
|---|---|
| `image_probe` | Size, physical layer chain, versions and status of the cached profile. Never hashes the image or runs pakunoda. `banners=true` also scans for Linux banners. |
| `image_profile` | Find the kernel profile (ISF): explicit, cache, pakunoda, vol3 symbol directories. |
| `image_open_view` | Write a `.mdview` for a `physical`, `kernel` or `process` view (`process` needs `pid`). A kernel or process view with no `isf` and no cached profile builds the profile with pakunoda. Set `build_profile=false` to refuse that build. |
| `image_processes` | `pslist` of a kernel or process view (pid, ppid, comm, uid, has_mm, `kernel_va` Location). Zero tasks is an error. |
| `image_translate` | Translate a virtual range of a view to physical addresses and image-file offsets. Give `va` (a `0x` address) or `offset` with `coordinate` (`va` or `vas`). `length` is 1 byte or more, up to 1 MiB. Each fragment reports the physical address, the page size, the image-file offset, and whether the page is present and captured. |
| `image_extract_process` | Extract a process view into an `.msl` file. |
| `image_siblings` | Sibling groups of one image (processes of one binary, grouped by ELF build-id): shape, roles, frame accounting per member. Optionally one `.mdview` per member. |
| `image_sibling_diff` | Differential analysis over one sibling group (`comm`, `pids` or `group`). It uses the `module_relative` regime for every shape and reports the shape and the reason. `align_by=virtual_address` overrides the regime. It builds a consensus over the private frames with pointer propagation. It returns the top candidates (structural, pointer or key_candidate, entropy over all members) with the VA of each member, the share class and a taxonomy label. It also returns the `per_process_long_term` regions and writes one `.mdview` per member. |

## Volatility 3 plugins

Module `vol3`, 18 tools.

| Tool | Purpose |
|---|---|
| `vol3_plugins` | The bundled Volatility 3 plugins of an OS family. |
| `vol3_describe` | The user requirements of a plugin (a bundled name, or `source` text). |
| `vol3_run` | Run a plugin over a `.mdview` in the call. The call blocks because the stdio process has no TaskManager. `case_dir` registers the table `vol3__<os>_<plugin>`. Other parameters: `limit`, `timeout_s`, `max_rows`, `column_map`. `source` plugins run **in-process without a sandbox**. The tool logs their SHA-256. |
| `vol3_query` | A read-only `sql` query or a `saved` query over a case. Neither parameter lists the saved queries. |
| `vol3_annotate` | One `plugin_row` annotation for each row of the location column of a registered run. |
| `vol3_scaffold` | The source text of a new plugin (kernel module, optional `pid` filter). |
| `vol3_check` | Load the plugin `source` (without a sandbox) and report its description or a structured failure. With `view_path`, also the requirements that are not satisfied. |
| `vol3_import` | Register an external vol3 output (Parquet, CSV or JSON) as a run of a `vol3__*` table. |
| `vol3_write_config` | Write a `vol` `config.json` that reproduces the layer stack of the view. |
| `vol3_source_list` | The stored user plugin sources of a case (name, sha256, size, updated, version). |
| `vol3_source_get` | One stored plugin source. `modified_externally` flags a manual edit. Optional `origin` (`user` or `synthesized`) selects one when both have the same name. |
| `vol3_source_put` | Store the plugin source as `<case>/plugins/<name>.py` and return the `vol3_check` result. The tool keeps the previous version in `plugins/history`. After that, `vol3_run`, `vol3_describe` and `vol3_check` accept `source_name` and `case_dir` in place of `source`. |
| `vol3_fixture_put` | Store a plugin fixture (plugin or stored source, view, arguments, row predicates) under `<case>/fixtures/vol3/`. |
| `vol3_fixture_list` | The stored plugin fixtures of a case. |
| `vol3_fixture_run` | Run a fixture. The verdict is `pass`, `fail` or `indeterminate`, with the result of each predicate. The tool files it as a `fixture_verdict` annotation. |
| `vol3_plugin_dir` | The installed `memdiver/vol3plugins` directory. This is the `vol -p` directory for `.msl` and for the secrets plugins. |
| `synthesize_vol3_plugin` | Build a Volatility 3 plugin from findings in up to 16 dumps. For single-key synthesis, supply `field_views` with a view and an oracle sample for each entry, and `negative_control` with a separate `.msl` capture. The full-image checks and the field checks share a verification budget of 3600 s. Examine each verdict and the aggregate `proven` result. |
| `vol3_discover` | Analyze a sibling group of one image, or two or more Memory Slice or image-view inputs, and verify the candidates. The candidate sources are differential analysis and keyscan. Use the verdict and the evidence for each member to tell proven results from incomplete analysis. By default, the result identifies proven keys by ID and fingerprint. `include_keys` adds the key bytes. Optional synthesis holds one member out of learning and reports the path of the emitted plugin. |

## Format oracles

Module `format_oracles`, 3 tools.
These tools give the shipped format oracles as a source for a bring-your-own oracle: `aead-generic`, `derived-state`, `gocryptfs-gcm`, `luks`, `packet-residue`, `ssh-kdf-consistency`, `x25519-dh-consistency`, `x25519-pubkey` and `xts-fsmagic`.

| Tool | Purpose |
|---|---|
| `format_oracles` | List the format oracles: candidate key lengths, cost of each verification, the evidence that each one needs, `unique`. |
| `suggest_format_oracle` | Tell which oracle fits a dump, and why (gocryptfs vault in `meta.json`, `.msl` KEY_HINT, process or module names). `suggestion` can be null. |
| `format_oracle_spec` | Build an oracle from its evidence (sample blob, gocryptfs vault file or directory, raw LUKS header). Returns the `oracle_path` and `oracle_config` that `brute_force` and `n_sweep` take. Grades `candidates_hex` and does not echo them. |

## Volatility 3 launcher and referee

Module `vol3_dev`, 3 tools.

| Tool | Purpose |
|---|---|
| `vol3_exec` | Run a plugin by name with the stock `vol` launcher (`-p memdiver/vol3plugins;plugin_dirs`, `-s symbol_dirs`, arguments after the name). The tool refuses a `-p` that holds `vol3/history`, a `;` in a path, and vol global options in `args` (`-p`, `--log`, any single-dash flag). `timeout_s` is 1 to 900. The tool does not check the path arguments of the plugin itself (for example `--oracle-sample <dir>`) against the read sandbox. A plugin that fails gives `ok: false` with `stderr_tail`. |
| `vol3_exec_view` | Run a plugin by name with the stock `vol` launcher on the image behind a kernel or process `.mdview`. The tool sets `-f` to the image of the view and `-s` to the profile of the view. `symbol_dirs` overrides the profile. A process view adds `--pid` when the plugin takes a pid argument and `args` has none. `case_dir` adds the plugins of that case. The result lists `exports`, the files the run wrote, each with `name`, `size` and `download_url`. The tool refuses an ambiguous plugin name (`vol3.exec.ambiguous_plugin`), a path that is not a view and a view with no profile. An image view (`image_open_view` with `view="image"`) runs only through this tool. |
| `vol3_referee` | Score a plugin by name against the ground-truth sidecars of a corpus (`<stem>.secrets.json`). For each capture and vol tree, it reports `recall`, `false_rows` (proven rows that no ground truth explains), `seconds` and `exit_status`. `spec` is a column spec: built in for each plugin, or an object with `claims` (`secret_path`, `match` hex_equal, contains or pid_va, `row_key_column`, `proven_column`/`proven_values`). One call takes at most 4 captures. Plugin files, plugin directories, launcher paths and spec files are CLI-only. |

## MSL structure

Module `structure`, 7 tools.

| Tool | Purpose |
|---|---|
| `get_connections` | List the network connections in an MSL file (pid, family, protocol, addresses). |
| `get_module_index` | List the MODULE_LIST_INDEX entries in an MSL file (uuid, base, size, path). |
| `get_import_provenance` | IMPORT_PROVENANCE records with the parsed note: kept and excluded regions, the materialized copy and the original EoC hash, and `region_names` (the VAS map stores trusted mapping names). Empty for a file that is not `.msl`. |
| `get_blocks` | List all blocks in an MSL file, grouped by category. |
| `detect_format` | Detect the binary format at an offset in the raw container of a dump. |
| `get_cross_references` | Cross-references between MSL blocks. |
| `identify_structure` | The structure overlay that matches best at an offset. |

## Format conversion

Module `dump_import`, 2 tools.

`import_raw_dump` converts a dump (raw, ELF core, minidump, `.msl`) to `.msl`.
`region_types` or `exclude_region_types` (for example `"heap,stack"`) limit the imported regions. The default is all regions.

| Category | Content |
|---|---|
| `heap`, `stack`, `image_code`, `image_data`, `mapped_file`, `shared`, `unclassified` | The seven older categories. |
| `runtime` (alias `image`) | Regions that the mapping name classifies as runtime or system memory: Android zygote and boot-image ART spaces, ART metadata, JIT caches, and kernel and device maps such as `[vdso]`, `[vvar]` and `/dev/*` on Android and Linux. |

The interactive default is `heap`, `stack` and `unclassified`. It does not include `runtime`.
To keep `runtime`, name it or supply `"all"`. A list of the seven older categories means "all but `runtime`".

| Tool | Purpose |
|---|---|
| `import_raw_dump` | Convert a dump to `.msl` with the region selection above. `materialize=true` writes a filtered copy of a `.msl` input in place of a verbatim copy. For an encrypted `.msl`, `key_file`, `passphrase` or `kem_key_file` supply the key material (`materialize` needs it). The tool encrypts the filtered copy again with the same key wrapping and a new nonce. `decrypt_output=true` selects a plaintext copy, and the result then carries a warning. For a raw dump, `maps_path` names a `/proc/<pid>/maps`-style memory map that splits the dump into real regions. The default is a `.maps` sidecar with the same name. The tool ignores a map that does not match the dump size and gives a warning. |
| `preview_import` | Preview the metadata of an import and write nothing. Returns the regions with their category, the counts and bytes per category, and what a `region_types` selection keeps or excludes. `key_file`, `passphrase` and `kem_key_file` let an encrypted `.msl` list its regions. The result has `encrypted` and `decrypted` flags. `layout` is `native`, `maps` (raw dump and memory map, `maps_path` or a sidecar found automatically) or `none` (raw dump as one unclassified region). `platform` is the target platform (`android`, `linux`, `windows`, ..., `null` when unknown). `platform_source` tells how the tool found it: `mapping_names` (Android markers in the mapping names), `header` (the `os_type` of the `.msl` header) or `format` (implied by the source format). Each entry of `regions` carries its mapping `name`. The name is `null` when the source has none or when an older `.msl` does not mark its names as trusted. `runtime_count` and `runtime_bytes` give the totals of the `runtime` regions, which the default selection drops. When such regions exist, a `notes` entry says so. |

## Pipeline stages

Module `pipeline_stages`, 10 tools.

| Tool | Purpose |
|---|---|
| `analyze_candidates` | Rank the candidate regions across N dumps. No oracle and no capture are necessary. |
| `search_reduce` | Reduce the candidates by variance, alignment and entropy. Returns the ranked regions in the result (`regions`, each with `rank`, `score` and its `score_components`), at most `max_returned`, with the flag `regions_truncated`. `candidates_path` holds all of them. `order` defaults to `rank` (floor kept, strongest first). `offset` keeps the floor in offset order, and `variance` drops it. |
| `brute_force` | Send the candidates through a decryption oracle. The tool first tests the oracle. It refuses an oracle that fails the test (for example, one that accepts random input) with `brute_force.oracle_unhealthy`. The memory-proof oracles (`derived-state`, `packet-residue`) get the memory of the reference dump and a fast screen. When the screened sweep proves fewer distinct keys than `expected_keys`, the tool tests the dropped windows again within `screen_fallback_budget` (default 8 oracle calls). A word-swapped copy of a key counts as the same key. |
| `n_sweep` | N-curve sweep with a convergence report. `escalate` defaults to `true`: a sweep without a floor at the last N when no checkpoint found a hit. `false` turns it off. |
| `emit_plugin` | Make a Volatility 3 plugin from a verified hit. |
| `emit_plugin_scudo` | Make and test the Volatility 3 plugin of a finished Scudo run, from its `hits_path` and `candidates_path`. The plugin finds the key by its Scudo block header and offset. It proves the key from memory alone. The test runs the plugin on each dump with the oracle of that dump. `test.pcap_only` counts the keys that the oracle proved and the plugin did not. See [the Scudo plugin](../heap/scudo_allocator.md#volatility-3-plugin). |
| `pipeline_run` | All stages in one call, with one verdict. See the notes below the table. |
| `search_reduce_windows_heap` | Windows process dumps (native `.msl`, 2 or more) to the `candidates.json` of one reference. The tool pairs segment heap and NT heap blocks across processes by signature and pointer-masked content. Returns the verdict `funnel`, the `opaque` areas and diagnostics. Send the result to `brute_force` with the same reference. |
| `search_reduce_go_heap` | Go process dumps (native `.msl`, 2 or more) to the `candidates.json` of one reference. The tool pairs Go heap slots (live and freed) across processes by span, then by anchor label, then by block signature. It runs the reduction steps inside the kept slots. Returns the verdict `funnel`, the `go_heap` pairing report, the `reduce` counts and diagnostics. `allocator` is `auto` or `golang`. Refusals use the same `goheap.*` codes as `pipeline_run(method="go_heap")`. Send the result to `brute_force` with the same reference. |
| `search_reduce_scudo` | Android Scudo process dumps (native `.msl`, 2 or more) to the `candidates.json` of one reference in its `vas` view. The tool pairs primary blocks across cold boots by signature, then by pointer-masked content, and gives each reference block a verdict. Returns the verdict `funnel` and diagnostics. `allocator` is `auto` (the reference heap must be detected as Scudo) or `scudo` (forced). Refusals use the same `scudo.*` codes as `pipeline_run(method="scudo")`. Send the result to `brute_force` with the same reference. |
| `suggest_pipeline_method` | Read-only. Returns the heap method that `pipeline_run(method="auto")` selects, with the reason and a probe for each dump. See the notes below the table. |

Notes on `pipeline_run`:

- `escalate` and `emit` have no default value. For a positional run they are on, and `false` turns them off. For a heap method they are off: the tool refuses an explicit `true` and accepts `false`. The exception is `method="scudo"` with `emit=true`: the run writes and tests the Scudo plugin. `emit_test_pcaps` gives one capture or null for each dump.
- `expected_keys` (at least N keys) also starts an escalation when brute force verified fewer distinct keys. The run keeps every additional key that the escalation verifies.
- The reduction order defaults to `rank`. Set `reduce_kwargs={"order": "offset"}` or `"variance"` to change it.
- `method="windows_heap"` (with `heap_allocator`) reduces Windows process dumps by heap block. `method="go_heap"` reduces Go process dumps by heap slot. `method="scudo"` reduces Android Scudo dumps by heap block.
- A heap method has no N-sweep, region filter, `reduce_kwargs`, escalation or plugin. The tool refuses an explicit request for one of them with a `winheap.*`, `goheap.*` or `scudo.*` code.
- `method="auto"` (the default) selects `windows_heap`, `go_heap`, `scudo` or `positional` from the dumps. A positional-only option always selects `positional`. `method="positional"` keeps an Android Scudo cohort positional.
- The result carries `method_effective`, `method_source` and `method_reason`.

`suggest_pipeline_method` selects the heap method in this order:

1. `windows_heap` when every dump is a Windows `.msl` with a parsed segment heap or NT heap.
2. `go_heap` for a Go cohort with readable runtime metadata.
3. `scudo` for a readable cohort in which every dump names a writable `[anon:scudo:primary*]` mapping and the reference heap is detected as Scudo.
4. `positional` in all other cases.

## Raw reads and address translation

Module `dump_inspect_raw`, 4 tools.

| Tool | Purpose |
|---|---|
| `read_hex_raw` | Read raw bytes from a dump file, encoded as base64. |
| `resolve_va` | Translate a virtual address to the file offset and the VAS offset of an MSL dump. |
| `search_bytes` | Search a dump for all occurrences of a byte pattern. |
| `get_page_states` | Show the MSL page model with three states (CAPTURED, FAILED, UNMAPPED). |

## Consensus

Module `consensus`, 6 tools.

| Tool | Purpose |
|---|---|
| `consensus` | Build a consensus variance vector for each byte. Writes `variance.npy`. |
| `aligned_window` | Read one window in every dump at the address that the consensus aligned. |
| `consensus_regions` | List every occurrence of a consensus class, in pages, with a jump option. |
| `consensus_reference_rows` | List the allocator-backed rows and the `build_id` for `consensus_reference_check`. Enable `propagate` with a VA alignment such as `module_relative`, and keep the dumps in reference-first order. Select the source and the expected target by `slab_offset` from these rows. Page with `next_after` until it is `null`. |
| `consensus_reference_check` | Compare an 8-byte little-endian reference across the selected rows. Use the build ID, the row offsets, the ordered captures and the options from `consensus_reference_rows`. Fields that cannot be read and reference offsets that are not available have separate statuses. |
| `anchor_consensus` | Consensus keyed by the distance from the anchor of each dump (for example, the key). See [](../user_guide/object_model.md). |

## Object models

Module `artifact_model`, 5 tools. See [](../user_guide/object_model.md).

| Tool | Purpose |
|---|---|
| `xref_pointers` | Find the captured words that hold a pointer into a target. |
| `propose_layout` | Propose field boundaries around a verified anchor, learned from N dumps. |
| `artifact_model_build` | Learn a layout and build the artifact model. |
| `artifact_model_export` | Export an artifact model (JSON) as a Volatility 3 plugin. |
| `artifact_model_validate` | Validate the plugin of a model on held-out captures against the ground truth. |

## Floor selection and export

Module `export`, 4 tools.

| Tool | Purpose |
|---|---|
| `auto_floor` | Select the variance floor automatically, with the oracle as referee, and give a verdict. `max_hits` collects more than one distinct key. `known_keys_hex` skips keys that are already verified. |
| `export_pattern` | Find a volatile region automatically and export a YARA, JSON or Vol3 pattern. |
| `manual_export_pattern` | Export a YARA, JSON or Vol3 pattern from a known offset and length. |
| `export_keylog` | Write a NSS key log for Wireshark from the recovered TLS secrets. |

## Known secret search

Module `locate`, 2 tools.

| Tool | Purpose |
|---|---|
| `locate_key` | Find a secret that you already have across N dumps. The answer has three values: found, absent or nothing searched. See [Locating a known key](../user_guide/locate_key.md). |
| `locate_field_across_pairs` | Search N dumps for a handshake field, each one from its own capture. |

## Detectors

Module `detectors`, 4 tools.

| Tool | Purpose |
|---|---|
| `scan_yara_rule` | Compile one YARA rule set and scan N dumps with it. |
| `verify_vol3_plugin` | Run a Volatility 3 plugin that MemDiver emitted over N dumps. |
| `score_detector_matches` | Score the detector matches against the known true intervals of the key. |
| `export_key_pattern` | Make a scan signature from the location of a known secret. |

## Packet captures

Module `pcap`, 3 tools.

| Tool | Purpose |
|---|---|
| `inspect_pcap` | Summarize the TLS sessions in a capture (the pcap arm and validate step). |
| `inspect_pcap_protocols` | List the content of a capture for the capture verifier: dissected protocols, sessions per adapter, the registered adapters and their key types. Needs tshark. |
| `verify_pcap_candidate` | Verify one candidate key (`candidate_hex`, sensitive) against a capture with the adapter of its protocol. Returns `key_verified`, `no_match` or `unavailable`. The tool never echoes the key. |

## Verification, experiments and capture

Module `experiment`, 3 tools.

| Tool | Purpose |
|---|---|
| `verify` | Check if a candidate key at an offset decrypts a known ciphertext. Set `include_coverage` to report the captured and requested byte counts. |
| `experiment` | Run the full experiment: spawn, dump, consensus, verify, emit. |
| `capture_dump` | Capture one dump of a running process and return the capture report. `target` is a pid or a process or Android package name. `device` is `local` (default), `usb`, `usb:<frida-id>` or `remote:<host>[:<port>]`. `tool` is memslicer (`.msl`), lldb (local only) or fridump (local and `usb`, raw file and `.maps` sidecar). The report lists each region that the tool did not capture under `skipped` and in `summary_warnings`. |

## Python functions

`mcp_server.tools` is a deprecated import path for the functions below.
Use `memdiver.app.tools` or the public `memdiver.services` interface in new code.

```{eval-rst}
.. automodule:: app.tools
   :members:
```
