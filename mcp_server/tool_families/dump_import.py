"""MCP tools: raw-dump import and preview.

Moved verbatim out of ``create_server`` (H12 move-only split); ``register``
defines them in the order ``create_server`` always used.
"""

import json
from typing import Optional

from .. import tools
from ._context import ToolContext


def register(mcp, ctx: ToolContext) -> None:
    """Register the MCP tools for: raw-dump import and preview."""
    _session = ctx.session

    @mcp.tool()
    def import_raw_dump(
        raw_path: str, output_path: str, pid: int = 0,
        region_types: Optional[str] = None,
        exclude_region_types: Optional[str] = None,
        materialize: bool = False,
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None, decrypt_output: bool = False,
        maps_path: Optional[str] = None,
    ) -> str:
        """Import a dump (raw .dump, ELF core, minidump, or .msl) to .msl.

        Without ``region_types`` / ``exclude_region_types`` EVERY region is
        imported (unchanged behaviour). ``region_types`` is a comma list of
        categories or ``"all"``: heap, stack, image_code, image_data,
        mapped_file, shared, unclassified, runtime (alias ``image``).
        ``runtime`` holds maps classified by mapping name (Android
        zygote/boot-image/ART metadata, JIT caches, kernel/device maps such
        as ``[vdso]``/``[vvar]``); it is NOT in the interactive default
        (heap, stack, unclassified), so name it or use ``"all"`` to keep it.
        Call ``preview_import`` first to see per-category counts/bytes. For
        ``.msl`` input the file is copied verbatim (selection applies at
        analysis time) unless ``materialize`` is true, which writes a filtered
        copy. When a selection is given the result adds ``selection``,
        ``excluded_region_count``, ``excluded_bytes``,
        ``secrets_only_in_excluded`` and ``warnings``.

        Encrypted ``.msl`` (spec §10): supply ``key_file`` (32-byte raw key
        file), ``passphrase`` (Argon2id) or ``kem_key_file`` (X25519/ML-KEM
        private key file) to materialize it. The filtered copy is
        RE-ENCRYPTED with the same key wrapping and a fresh nonce (the same
        material opens it; result ``reencrypted: true``). ``decrypt_output``
        writes a PLAINTEXT copy instead (``decrypted_output: true`` plus a
        warning). Missing/wrong key on materialize -> error, nothing written.
        Key material is never cached or logged.

        Raw dumps have no memory layout (one unclassified region) unless a
        ``/proc/<pid>/maps``-style memory map describes them: ``maps_path``
        names it, else a ``.maps`` sidecar with the same name is used
        (``foo.gdb_raw.bin`` -> ``foo.gdb_raw.maps``, else ``foo.maps``).
        Then every maps entry becomes a region at its real address with a
        real category. A map that does not match the dump size is ignored
        with a warning.
        """
        return json.dumps(tools.import_raw_dump(
            _session, raw_path, output_path, pid,
            selection=region_types, materialize=materialize,
            exclude=exclude_region_types, key_file=key_file,
            passphrase=passphrase, kem_key_file=kem_key_file,
            decrypt_output=decrypt_output, maps_path=maps_path))

    @mcp.tool()
    def preview_import(
        path: str, region_types: Optional[str] = None,
        exclude_region_types: Optional[str] = None,
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None, maps_path: Optional[str] = None,
    ) -> str:
        """Preview the regions an import of ``path`` would emit (writes nothing).

        Returns ``format``, ``is_msl``, every region with its ``category``,
        per-category ``totals`` (count, bytes) and a ``summary`` of what
        ``region_types`` / ``exclude_region_types`` would keep and exclude.
        Use it to choose ``import_raw_dump``'s region selection.

        ``encrypted`` / ``decrypted`` flag an AEAD-encrypted ``.msl``; pass
        ``key_file`` / ``passphrase`` / ``kem_key_file`` to list its regions.

        ``layout`` is ``native`` (format records it), ``maps`` (raw dump +
        memory map; ``maps_path`` or an auto-detected ``.maps`` sidecar) or
        ``none`` (raw dump: one unclassified region, categories cannot be
        separated).

        ``platform`` is the target platform (``android``, ``linux``,
        ``windows``, ...; null when unknown) and ``platform_source`` how it
        was determined (``mapping_names``, ``header`` or ``format``). Each
        region carries its mapping ``name`` (null when the source has none).
        ``runtime_count`` / ``runtime_bytes`` total the ``runtime`` regions
        (Android zygote/boot-image/ART metadata, JIT, kernel/device maps);
        they are dropped by the default selection, and a ``notes`` entry
        says so when any exist.
        """
        return json.dumps(tools.preview_import(
            _session, path, selection=region_types,
            exclude=exclude_region_types, key_file=key_file,
            passphrase=passphrase, kem_key_file=kem_key_file,
            maps_path=maps_path))
