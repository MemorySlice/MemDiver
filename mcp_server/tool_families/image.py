"""MCP tools: image.* memory-image views.

Moved verbatim out of ``create_server`` (H12 move-only split); ``register``
defines them in the order ``create_server`` always used.
"""

from typing import Any, Dict, List, Optional

from memdiver.app import tools_image, tools_sibling_diff

from ._context import ToolContext


def register(mcp, ctx: ToolContext) -> None:
    """Register the MCP tools for: image.* memory-image views."""
    # -- image.* : memory-image views. The MCP server has no TaskManager (it is
    # a stdio process), so the slow steps run inline and the call blocks: the
    # first ``image_open_view``/``image_profile`` on a multi-GB image hashes it
    # and pakunoda may take ~15 s.
    @mcp.tool()
    def image_probe(image_path: str, banners: bool = False,
                    isf: Optional[str] = None) -> str:
        """Cheap facts about a memory image: size, physical layer chain, profile status.

        Never hashes the image and never runs pakunoda; ``profile.status`` is
        ``unknown`` until ``image_profile``/``image_open_view`` has hashed it.
        ``banners=true`` also scans the raw image for Linux banners (may read
        all of it).
        """
        return tools_image.image_probe_result(image_path, banners, isf)

    @mcp.tool()
    def image_profile(image_path: str, isf: Optional[str] = None,
                      allow_pakunoda: bool = True) -> str:
        """Resolve the kernel profile (ISF): explicit -> cache -> pakunoda -> vol3 dirs.

        Slow on a first run (pakunoda ~15 s, maps the whole image); the result
        is cached so ``image_open_view`` finds it.
        """
        return tools_image.image_profile_result(image_path, isf, allow_pakunoda)

    @mcp.tool()
    def image_open_view(image_path: str, view: str, pid: Optional[int] = None,
                        isf: Optional[str] = None, case_dir: Optional[str] = None,
                        out_path: Optional[str] = None, no_profile: bool = False,
                        paging: Optional[Dict[str, Any]] = None, draft: Optional[str] = None,
                        draft_version: Optional[str] = None) -> str:
        """Write a ``.mdview`` descriptor for a view of the image; returns its path.

        ``view`` is ``physical``, ``kernel`` or ``process`` (needs ``pid``). The
        descriptor opens like any dump (hex/search/regions tools accept it). A
        kernel/process view needs a profile: run ``image_profile`` first, or pass
        ``draft`` (+ ``draft_version``, with ``case_dir``) to use an ISF draft, or
        ``no_profile`` for a kernel view without any ISF (``paging``:
        ``{pgd_phys, arch, va_bits, ...}``; without ``pgd_phys`` a verified root is found).
        Default location: ``<case_dir>/views/``.
        """
        return tools_image.image_open_view_result(
            image_path, view, pid, isf, case_dir, out_path, no_profile=no_profile,
            paging=paging, draft=draft, draft_version=draft_version)

    @mcp.tool()
    def image_processes(view_path: str) -> str:
        """List the tasks (pid, ppid, comm, uid, has_mm, kernel_va Location) of a view.

        Zero tasks is reported as an error (wrong profile or paging depth).
        """
        return tools_image.image_processes_result(view_path)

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
                           propagate: bool = True, case_dir: Optional[str] = None) -> str:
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
        """
        return tools_sibling_diff.sibling_diff_result(
            image_path, isf, comm, pids, group, include_parent, frames, top, align_by,
            propagate, case_dir)
