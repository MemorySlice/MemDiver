"""Persist an aligned consensus's slab-to-VA layout so hits map back to VAs.

An aligned build (VA / module-relative / private-frames / propagated rows) lays
its compared bytes end to end in a dense *slab*; ``variance.npy``,
``reference.bin`` and every downstream hit offset are slab offsets. Without the
layout those offsets cannot be turned back into a virtual address in any dump.

:func:`write_slab_layout` saves ``cm.msl_layout`` (rows ``(slab_offset, length,
[va per dump])``) as ``slab_layout.json`` beside the variance;
:func:`slab_offset_to_va` maps a slab offset back to the VA in one dump. The
mapping itself is :meth:`ConsensusVector.slab_to_va` on a vector rebuilt from
the saved rows, so there is one inverse, not a second spelling of it.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Union

__all__ = ["SLAB_LAYOUT_FILENAME", "write_slab_layout", "load_slab_layout",
           "slab_offset_to_va"]

SLAB_LAYOUT_FILENAME = "slab_layout.json"


def write_slab_layout(cm: Any, out_dir: Union[str, Path],
                      dump_paths: Sequence[str]) -> Optional[Path]:
    """Write ``slab_layout.json`` for an aligned *cm*; ``None`` for a flat build.

    ``dump_paths`` (in build order) names what ``dump_index`` refers to.
    """
    if not cm.msl_layout:
        return None
    payload: Dict[str, Any] = {
        "dump_paths": [str(p) for p in dump_paths],
        "size": int(cm.size),
        "rows": [[int(slab), int(length), [int(va) for va in vas]]
                 for slab, length, vas in cm.msl_layout],
    }
    path = Path(out_dir) / SLAB_LAYOUT_FILENAME
    path.write_text(json.dumps(payload))
    return path


def load_slab_layout(path: Union[str, Path]) -> Any:
    """A :class:`ConsensusVector` carrying only the saved layout (for mapping)."""
    from memdiver.engine.consensus import ConsensusVector

    payload = json.loads(Path(path).read_text())
    rows: List[Any] = [(int(s), int(n), [int(v) for v in vas])
                       for s, n, vas in payload["rows"]]
    cm = ConsensusVector()
    cm.size = int(payload["size"])
    cm.msl_layout = rows
    return cm


def slab_offset_to_va(path: Union[str, Path], dump_index: int,
                      slab_offset: int) -> int:
    """VA in dump *dump_index* of slab byte *slab_offset*, or -1 (no mapping)."""
    return int(load_slab_layout(path).slab_to_va(dump_index, slab_offset))
