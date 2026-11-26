"""Save the mapping from aligned result offsets to capture addresses.

Aligned results store their compared ranges back to back. Each
saved row records the result offset and length and one address
per source. Use the saved layout to translate an offset in
``variance.npy``, the reference bytes, or a later finding.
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
    """Write the layout JSON and return its path.

    List *dump_paths* in build order. A consensus without layout
    rows returns ``None`` and writes no file.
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
    """Load a vector with only the length and layout needed for translation."""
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
    """Translate an aligned byte offset to an address in one source.

    *dump_index* uses the saved build order. Return -1 when the
    offset has no mapping in that source.
    """
    return int(load_slab_layout(path).slab_to_va(dump_index, slab_offset))
