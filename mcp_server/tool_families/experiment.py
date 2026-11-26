"""Register MCP tools for candidate verification, capture experiments, and single captures."""

import json
from typing import List, Optional

from memdiver.app import experiment_orchestration

from .. import tools_pipeline
from ._context import ToolContext


def register(mcp, ctx: ToolContext) -> None:
    """Register the tools and use the session's region filter for experiments."""
    _session_region_filter = ctx.session_region_filter

    # ------------------------------------------------------------------
    # verify + experiment — the two capabilities lifted into shared
    # producers in Phase 5 (previously CLI/API-only), now reachable here too.
    # ------------------------------------------------------------------

    @mcp.tool()
    def verify(
        dump_path: str, offset: int, ciphertext_hex: str, length: int = 32,
        cipher: str = "AES-256-CBC", iv_hex: Optional[str] = None,
        nonce_hex: Optional[str] = None, aad_hex: Optional[str] = None,
        tag_hex: Optional[str] = None,
        view: Optional[str] = None,
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None,
        include_coverage: bool = False,
    ) -> str:
        """Verify a candidate key read at an offset decrypts a known ciphertext.

        The offset is read through the dump's memory projection (VAS for
        ``.msl``) unless ``view`` ("raw" / "vas" / "va") names the view it
        addresses; encrypted containers are decrypted with the key material.
        AEAD ciphers (GCM, ChaCha20-Poly1305) authenticate a real record via the
        optional ``nonce_hex`` / ``aad_hex`` / ``tag_hex`` parameters.
        Set ``include_coverage`` to report captured and requested byte counts.
        """
        from memdiver.app.key_material import key_material_kwargs
        return json.dumps(tools_pipeline.verify_key_result(
            dump_path=dump_path, offset=offset, length=length,
            ciphertext_hex=ciphertext_hex, cipher=cipher, iv_hex=iv_hex,
            nonce_hex=nonce_hex, aad_hex=aad_hex, tag_hex=tag_hex, view=view,
            include_coverage=include_coverage,
            key_material=key_material_kwargs(key_file, passphrase, kem_key_file),
        ))

    @mcp.tool()
    def experiment(
        target: str, output_dir: str, num_runs: int = 10,
        tools: Optional[List[str]] = None, export_format: str = "volatility3",
        convergence: bool = False, max_fp: int = 0,
        region_filter: Optional[str] = None,
        key_file: Optional[str] = None, passphrase: Optional[str] = None,
        kem_key_file: Optional[str] = None,
        force_memory: bool = False,
    ) -> str:
        """Run a capture experiment and export its results.

          The experiment captures repeated runs of the target, compares
          them, and checks candidates. It requires a local capture tool.
          The optional capture extra supplies Frida Tools and MemSlicer.
          The operating system supplies LLDB.

          In ``.msl`` analysis, a supplied region filter changes the view
          and its offsets. Omit the filter to use the session setting, or
          pass ``all`` to turn that setting off. An over-budget consensus
          build reports ``memory_budget_exceeded``. Set ``force_memory``
          to continue without that check.
        """
        from memdiver.app.key_material import key_material_kwargs
        return json.dumps(experiment_orchestration.experiment_result(
            target=target, output_dir=output_dir, num_runs=num_runs,
            tools=tools, export_format=export_format,
            convergence=convergence, max_fp=max_fp,
            region_filter=_session_region_filter(region_filter),
            key_material=key_material_kwargs(key_file, passphrase, kem_key_file),
            force=force_memory,
        ))

    @mcp.tool()
    def capture_dump(
        target: str, output: str, tool: str = "memslicer",
        device: str = "local", max_region_size: Optional[int] = None,
        include_large_readonly: bool = False, timeout: Optional[float] = None,
    ) -> str:
        """Capture ONE dump of a running process and return the capture report.

        ``target`` is a pid or a process / Android package name. ``device``:
        ``local`` (default), ``usb`` (first USB device), ``usb:<frida-id>``
        (e.g. ``usb:emulator-5554``) or ``remote:<host>[:<port>]``; lldb is
        local-only, fridump supports local and ``usb``. ``tool``: memslicer
        (``.msl``), lldb or fridump (raw bin + ``.maps`` sidecar). Every region
        not captured is listed under ``skipped`` (base/size/reason) and in
        ``summary_warnings``; ``max_region_size`` is an explicit cap (skipped
        regions are reported), ``include_large_readonly`` makes lldb also take
        the >= 100 MiB read-only regions (macOS shared cache).
        """
        return json.dumps(experiment_orchestration.capture_result(
            target=target, output=output, tool=tool, device=device,
            max_region_size=max_region_size,
            include_large_readonly=include_large_readonly, timeout=timeout,
        ))
