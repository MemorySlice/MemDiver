# msl/

Memory Slice (`.msl`) stores process memory and capture metadata in blocks.
The reader uses a memory map to access the file. See the
[Memory Slice 1.1 specification](../file_formats/msl_v1_1_0.md) and the
[earlier 1.0 specification](../file_formats/msl_v1_0_0.md).

- `MslReader` — mmap, endian-aware, decrypts encrypted containers when key material is supplied (`tag_status` reports the outcome), zstd/lz4 block decompression, integrity checks based on the container hash algorithm, cached per-block collectors.
- `MslWriter` — Writes containers and computes `END_OF_CAPTURE.file_hash` as a streaming digest.
- `importer` — `import_dump` converts foreign dumps (ELF core, Windows minidump, legacy raw `.dump`, and passes an existing `.msl` through) to `.msl`, mapping `CryptoSecret` → `MslKeyType` / `MslProtocol`.
- Block types: `MEMORY_REGION`, `MODULE_ENTRY`, `KEY_HINT`, `PROCESS_IDENTITY`, `VAS_MAP`, `PROCESS_TABLE`, `CONNECTION_TABLE`, `HANDLE_TABLE`, `RELATED_DUMP`, `IMPORT_PROVENANCE`, `END_OF_CAPTURE`, plus a `MslGenericBlock` fallback for forward compatibility.

:::{note}
Kaitai Struct is used only for foreign binaries (ELF, PE, Mach-O) under `core/binary_formats/kaitai_compiled/`. The `.msl` format itself is hand-rolled.
:::
