"""Compatibility checks for a selected process-dump cohort."""

from pathlib import Path

from memdiver.core.dump_source import MslDumpSource, open_dump
from memdiver.core.region_align import build_dump_region_map


def check_process_captures(paths: list[Path]) -> dict:
    """Compare platform, region coordinates, and binary identity across captures.

    Return one check result per input path. For Memory Slice inputs,
    compare OS and architecture along with region keys and captured
    page offsets. Binary identity is a separate result. The check
    reports a mismatch if executable paths or known module hashes
    disagree. Confirming a match requires recorded module hashes.
    """
    rows = []
    common_pages: dict[tuple[str, int], set[int]] | None = None
    platforms = set()
    executable_paths = set()
    executable_hashes = set()
    unidentified = False
    for index, path in enumerate(paths):
        row = {"path": str(path), "format": None, "executable": None, "error": None}
        rows.append(row)
        try:
            if not path.is_file():
                row["error"] = "Capture is not a regular file."
                continue
            source = open_dump(path)
            if not isinstance(source, MslDumpSource):
                row["error"] = "This format has no Memory Slice region metadata."
                continue
            with source:
                reader = source.get_reader()
                header = reader.file_header
                row["format"] = "msl"
                platforms.add((header.os_type, header.arch_type))
                processes = reader.collect_process_identity()
                modules = reader.collect_modules()
                executable = processes[-1].exe_path if processes else None
                if not executable and modules:
                    executable = modules[0].path
                digest = next((module.disk_hash for module in modules
                               if module.path == executable and any(module.disk_hash)), None)
                row["executable"] = executable
                if executable:
                    executable_paths.add(executable)
                if digest:
                    executable_hashes.add(digest)
                else:
                    unidentified = True
                regions = build_dump_region_map(index, reader, metadata_only=True).regions.values()
                if common_pages is None:
                    common_pages = {(r.key, r.page_size): set(r.captured_pages) for r in regions}
                else:
                    shared = {}
                    for region in regions:
                        key = (region.key, region.page_size)
                        if key in common_pages:
                            pages = common_pages[key].intersection(region.captured_pages)
                            if pages:
                                shared[key] = pages
                    common_pages = shared
        except Exception as exc:
            row["error"] = str(exc) or type(exc).__name__

    valid = bool(rows) and all(row["error"] is None for row in rows)
    if len(executable_paths) > 1 or len(executable_hashes) > 1:
        binary = "mismatch"
    elif unidentified or not executable_hashes:
        binary = "unverified"
    else:
        binary = "match"
    return {
        "captures": rows,
        "binary_identity": binary,
        "platform_compatible": valid and len(platforms) == 1,
        "can_align": valid and len(platforms) == 1 and bool(common_pages),
        "shared_regions": len(common_pages or {}),
    }
