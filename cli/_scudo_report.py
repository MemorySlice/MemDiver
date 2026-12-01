"""Print a heap-block candidate reduction summary (Scudo / Windows / Go heap) to stderr."""

import sys
from pathlib import Path
from typing import Any, Dict, Optional, TextIO

#: How each verdict reads in the funnel.
_KEPT, _DROPPED, _NOT_JUDGED = "kept", "dropped", "not judged"


def _kib(nbytes: int) -> str:
    return f"{nbytes / 1024:.1f} KiB"


def _print_consensus_line(result: Dict[str, Any], tag: str, err: TextIO) -> None:
    cons = result["consensus"]
    print(f"memdiver: search-reduce[{tag}] {result['version']} over {result['N']} "
          f"dump(s), {cons['method']} {cons['version']}: {cons['aligned_rows']} "
          f"aligned row(s), {cons['ambiguous_signatures']} ambiguous / "
          f"{cons['missing_signatures']} missing signature(s)", file=err)


def _funnel_size(funnel: Dict[str, Dict[str, int]]) -> "tuple[int, int]":
    return (sum(b["chunks"] for b in funnel.values()),
            sum(b["bytes"] for b in funnel.values()))


def _print_funnel_rows(funnel: Dict[str, Dict[str, int]], unit: str,
                       err: TextIO) -> None:
    """One row per verdict: kept / dropped / not judged, count and bytes."""
    from memdiver.engine.heap_block_verdicts import KEEP_VERDICTS, NOT_JUDGED_VERDICTS

    for verdict, bucket in funnel.items():
        if verdict in KEEP_VERDICTS:
            label = _KEPT
        elif verdict in NOT_JUDGED_VERDICTS:
            label = _NOT_JUDGED
        else:
            label = _DROPPED
        print(f"memdiver:   {label:<10} {verdict:<27} {bucket['chunks']:>8} "
              f"{unit}(s) {_kib(bucket['bytes']):>12}", file=err)


def _print_totals_and_diagnostics(result: Dict[str, Any], output: str,
                                  err: TextIO) -> None:
    totals = result["totals"]
    sizes = ",".join(str(k) for k in totals["key_sizes"])
    print(f"memdiver: -> {totals['regions']} region(s), {_kib(totals['bytes'])}, "
          f"{totals['windows']} window(s) (key sizes {sizes}, stride "
          f"{totals['stride']}) -> {output}", file=err)
    for diag in result["diagnostics"]:
        tag = "WARNING —" if diag["severity"] == "warning" else "note —"
        print(f"memdiver: {tag} {diag['message']}", file=err)


def _print_refinement(refinement: Optional[Dict[str, Any]], err: TextIO) -> None:
    """The window refinement's stages, when one ran: kept chunks to key windows."""
    if not refinement or not refinement.get("enabled"):
        print("memdiver: window refinement off: every kept chunk is written whole",
              file=err)
        return
    entropy = refinement["entropy"]
    gate = ("entropy gate " + ", ".join(
        f">= {bits} @ {size} B" for size, bits in entropy["thresholds"].items())
        if entropy["enabled"] else "entropy gate off")
    words = refinement["words"]
    print(f"memdiver: window refinement {refinement['version']}: "
          f"{words['novel']} of {words['in']} {refinement['word_bytes']}-byte "
          f"word(s) occur in none of the {refinement['foreign_dumps']} other "
          f"dump(s); {gate}", file=err)
    for size, stage in refinement["windows"].items():
        print(f"memdiver:   key size {size:>4}: {stage['in']:>10} window(s) -> "
              f"{stage['novel']:>9} new -> {stage['kept']:>9} kept", file=err)
    chunks, nbytes = refinement["chunks"], refinement["bytes"]
    print(f"memdiver:   {chunks['kept']} of {chunks['in']} kept chunk(s) hold "
          f"{refinement['runs']} run(s), {_kib(nbytes['kept'])} of "
          f"{_kib(nbytes['in'])}", file=err)


def print_scudo_funnel(result: Dict[str, Any], output: str) -> None:
    """The funnel on stderr: scope, every verdict, the refinement, the total,
    the diagnostics."""
    err = sys.stderr
    _print_consensus_line(result, "scudo", err)
    scope = result["region_scope"]
    funnel = result["funnel"]
    chunks, nbytes = _funnel_size(funnel)
    print(f"memdiver: reference {Path(result['reference_dump']).name} "
          f"[{scope['kind']}: {scope['rw_regions_scanned']}/{scope['rw_regions']} "
          f"RW region(s), {_kib(scope['bytes_scanned'])} scanned]: {chunks} "
          f"chunk(s), {_kib(nbytes)}", file=err)
    _print_funnel_rows(funnel, "chunk", err)
    _print_refinement(result.get("refinement"), err)
    _print_totals_and_diagnostics(result, output, err)


def print_winheap_funnel(result: Dict[str, Any], output: str) -> None:
    """The Windows heap method's funnel, in the same layout as the Scudo one.

    The scope line names the reference's parsed heap (allocator, heap kinds,
    allocated blocks) and its undecoded (opaque) areas instead of RW regions.
    """
    err = sys.stderr
    _print_consensus_line(result, "winheap", err)
    scope = result["region_scope"]
    opaque = result["opaque"]
    funnel = result["funnel"]
    blocks, nbytes = _funnel_size(funnel)
    kinds = "+".join(scope["heap_kinds"]) or "no heap"
    print(f"memdiver: reference {Path(result['reference_dump']).name} "
          f"[{scope['allocator']}: {kinds}, {scope['blocks']} allocated block(s), "
          f"{opaque['areas']} opaque area(s) {_kib(opaque['bytes'])}]: {blocks} "
          f"block(s), {_kib(nbytes)}", file=err)
    _print_funnel_rows(funnel, "block", err)
    _print_totals_and_diagnostics(result, output, err)


def print_goheap_funnel(result: Dict[str, Any], output: str) -> None:
    """The Go heap method's funnel, in the same layout as the Windows one.

    The scope line names the reference's parsed Go heap (Go version, spans,
    live / freed slots) and the slots the reduce gates kept.
    """
    err = sys.stderr
    _print_consensus_line(result, "goheap", err)
    scope = result["region_scope"]
    funnel = result["funnel"]
    slots, nbytes = _funnel_size(funnel)
    version = scope.get("go_version") or "unknown Go version"
    print(f"memdiver: reference {Path(result['reference_dump']).name} "
          f"[{version}: {scope['spans']} span(s), {scope['live_slots']} live / "
          f"{scope['freed_slots']} freed slot(s)]: {slots} slot(s), "
          f"{_kib(nbytes)}", file=err)
    _print_funnel_rows(funnel, "slot", err)
    _print_totals_and_diagnostics(result, output, err)


#: Each heap method's funnel printer (``app.heap_methods`` names the methods).
FUNNEL_PRINTERS = {
    "scudo": print_scudo_funnel,
    "windows_heap": print_winheap_funnel,
    "go_heap": print_goheap_funnel,
}
