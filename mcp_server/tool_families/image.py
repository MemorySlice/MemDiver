"""Register MCP tools for memory images and process views."""

from typing import Any, Dict, List, Optional

from memdiver.app import tools_image, tools_sibling_diff

from ._context import ToolContext


def register(mcp, ctx: ToolContext) -> None:
    """Register the memory image tools on the MCP server."""
    # -- image.* : memory-image views. The MCP server has no TaskManager (it is
    # a stdio process), so the slow steps run inline and the call blocks: the
    # first ``image_open_view``/``image_profile`` on a multi-GB image hashes it
    # and pakunoda may take ~15 s.
    @mcp.tool()
    def image_probe(image_path: str, banners: bool = False,
                    isf: Optional[str] = None) -> str:
        """Report image size, physical layers, and profile status.

          The probe uses cached metadata or the supplied ISF. It does not
          calculate an image hash or run Pakunoda. Set ``banners`` to scan
          for Linux banners. This scan can read the full image.
        """
        return tools_image.image_probe_result(image_path, banners, isf)

    @mcp.tool()
    def image_profile(image_path: str, isf: Optional[str] = None,
                      allow_pakunoda: bool = True) -> str:
        """Resolve a kernel profile using the supplied ISF, cache, Pakunoda, or Volatility directories.

          The first call can read the entire image to hash it and resolve
          the profile. Set ``allow_pakunoda`` to false to skip that provider.
        """
        return tools_image.image_profile_result(image_path, isf, allow_pakunoda)

    @mcp.tool()
    def image_open_view(image_path: str, view: str, pid: Optional[int] = None,
                        isf: Optional[str] = None, case_dir: Optional[str] = None,
                        out_path: Optional[str] = None, no_profile: bool = False,
                        paging: Optional[Dict[str, Any]] = None, draft: Optional[str] = None,
                        draft_version: Optional[str] = None,
                        build_profile: bool = True) -> str:
        """Write a physical, kernel, process, or image view descriptor and return its path.

          An ``image`` view (the image plus its ISF, any OS, e.g. Windows) has no
          in-process address space: run Volatility 3 plugins on it with
          ``vol3_exec_view``.

          With no ISF and nothing cached, the profile is built with Pakunoda
          (can read the whole image) and used in this call. Set
          ``build_profile`` to false to require ``isf`` or a cached profile.

          Supply a PID for a process view. Kernel and process views usually
          use an ISF. To use a case ISF draft, supply ``draft`` and
          ``case_dir``, with ``draft_version`` if needed. For a kernel view
          without a profile, set ``no_profile`` and supply paging options
          or let MemDiver discover the paging root.

          Use ``out_path`` to write a new descriptor at a specific path.
          The default is the selected case's views directory, or an
          image-named case if no case is supplied.
        """
        return tools_image.image_open_view_result(
            image_path, view, pid, isf, case_dir, out_path, no_profile=no_profile,
            paging=paging, draft=draft, draft_version=draft_version,
            build_profile=build_profile)

    @mcp.tool()
    def image_processes(view_path: str) -> str:
        """List tasks from a profiled kernel or process view.

          If no tasks are found, return an error. An incorrect profile or
          paging depth can cause an empty task list.
        """
        return tools_image.image_processes_result(view_path)

    @mcp.tool()
    def image_translate(view_path: str, va: Optional[str] = None, length: int = 1,
                        offset: Optional[int] = None, coordinate: Optional[str] = None) -> str:
        """Translate a view's virtual range to physical addresses and image-file offsets.

          ``va`` is a ``0x`` hex address, or give a hex-view ``offset`` with its
          ``coordinate`` (``va`` / ``vas``) instead; ``length`` is at most 1 MiB.
          Each fragment reports its physical address, page size, image-file
          offset, and whether the page is present and captured.
        """
        from memdiver.core.path_sandbox import admit
        from memdiver.core.sandbox_roots import sandbox_roots
        roots = sandbox_roots(ctx.session.dataset_root)
        return tools_image.image_translate_result(view_path, va, length,
                                                  admit_read=lambda path: admit(path, roots),
                                                  offset=offset, coordinate=coordinate)

    @mcp.tool()
    def image_extract_process(view_path: str, out_path: str) -> str:
        """Extract the process of a process ``.mdview`` into an ``.msl`` file."""
        return tools_image.image_extract_process_result(view_path, out_path)

    @mcp.tool()
    def image_siblings(image_path: str, isf: Optional[str] = None, comm: Optional[str] = None,
                       min_members: int = 1, include_parent: bool = False,
                       accounting: bool = True, open_views: bool = False,
                       case_dir: Optional[str] = None, split_families: bool = True) -> str:
        """Sibling groups of one image: several processes of one binary (ELF build-id,
        fallback exe path / comm) that can stand in for the N captures of a differential.

        Per group: shape (``forked``/``independent``/``mixed``), lineage family root, role
        hints (the ``listener`` is listed but not analysed unless ``include_parent``) and,
        with ``accounting``, per-member frame accounting classified within the group (rss,
        private_dirty/clean, shared_lineage/file, shmem, zero, swapped, private_pct, smear;
        bytes). Walks every analysed member's page tables (seconds per process). Needs a
        profile (``image_profile`` first, or ``isf``). ``open_views`` writes one process
        ``.mdview`` per analysed member into ``case_dir`` and returns the paths.
        """
        return tools_image.image_siblings_result(
            image_path, isf, comm, min_members, include_parent, accounting, open_views,
            case_dir, split_families)

    @mcp.tool()
    def image_sibling_diff(image_path: str, isf: Optional[str] = None,
                           comm: Optional[str] = None, pids: Optional[List[int]] = None,
                           group: Optional[int] = None, include_parent: bool = False,
                           frames: str = "private", top: int = 50, align_by: str = "auto",
                           propagate: bool = True, case_dir: Optional[str] = None,
                           symbol_dirs: Optional[List[str]] = None,
                           threads: bool = False) -> str:
        """Differential over the sibling processes of ONE image: N processes of one binary
        stand in for N captures; returns ranked key candidates with every member's VA.

        Select the group by ``comm`` (the only group of that comm with >= 2 members),
        ``pids`` or ``group`` (index into ``image_siblings`` groups). Members default to
        sessions/workers (listener/monitors join with ``include_parent``). The alignment
        regime is module_relative for every shape (``regime`` reports shape and reason;
        ``align_by="virtual_address"`` overrides). Candidates
        (structural/pointer/key_candidate, entropy over all members, top ``top``) carry
        per-member ``va``/``share_class``, score, class counts, ``propagation`` path/state
        and a ``taxonomy``: session_secret_candidate / group_tier / unclassified; plus
        ``per_process_long_term`` (invariant, high entropy, private in every member).
        Writes one process ``.mdview`` per member into ``case_dir``. Seconds per member.
        A Windows kernel ISF as ``isf`` extracts each member as an ``.msl`` slice via
        ``vol`` instead (``symbol_dirs``: extra ``vol -s`` dirs; ``threads``: also store
        each thread's registers, needed for thread-rooted synthesis).
        """
        return tools_sibling_diff.sibling_diff_result(
            image_path, isf, comm, pids, group, include_parent, frames, top, align_by,
            propagate, case_dir, symbol_dirs=list(symbol_dirs or ()), threads=threads)
