"""Resolve a typed Windows address from an admitted image descriptor."""

from pathlib import Path
from typing import Optional

from memdiver.core.image.isf_os import isf_os_family
from memdiver.core.image.view_descriptor import ViewDescriptor


def windows_physical_address(source: ViewDescriptor, path: Path, start: int,
                             length: int, space: str, pid: Optional[int]) -> Optional[int]:
    """Use the view's symbols with a fixed, bounded Volatility mapping operation."""
    from memdiver.app.tools_vol3_dev import vol3_exec_result
    from memdiver.app.vol3_view_exec import _view_symbol_dir
    from memdiver.core.service_errors import CapabilityError

    isf = source.isf_path(path)
    if isf is None or isf_os_family(isf) != "windows":
        return None
    image = source.image_path(path)
    args = ["--address", str(start), "--length", str(length)]
    if space == "process_va":
        if pid is None:
            return None
        args.extend(("--process", str(pid)))
    try:
        result = vol3_exec_result(
            "memdiver._windows_location._WindowsLocation", str(image), resolved_image=image,
            symbol_dirs=[str(_view_symbol_dir(isf, "windows"))],
            args=args, timeout_s=30, max_rows=1).payload
    except CapabilityError:
        return None
    rows = result.get("rows", ())
    if not result.get("ok") or len(rows) != 1:
        return None
    value = rows[0].get("Physical")
    return value if type(value) is int and 0 <= value < 2**64 else None
