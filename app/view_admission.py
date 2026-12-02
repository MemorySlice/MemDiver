"""Admit the files a ``.mdview`` names: its image and its ISF profile.

A descriptor may point anywhere, so every surface that acts on a view checks the
image and ISF against its own read policy before use. This is the one place
that does it: :func:`admit_view_target` for a descriptor already read (the
``vol3 exec-view`` path) and :func:`admit_view_files` for a view path (RAM map,
translate).

Both admit the image and the ISF first and only then check that they exist, so a
refusal never tells whether a file outside the policy exists. A moved or
unmounted image raises ``NOT_FOUND`` ``image_not_found``, a missing profile
``isf_not_found``, instead of failing later while hashing.
"""

from __future__ import annotations

from pathlib import Path
from typing import Callable, Optional, Tuple, Union

from memdiver.core.image.view_descriptor import (ViewDescriptor, read_view_descriptor,
                                                 require_address_space)
from memdiver.core.service_errors import require_file

#: Admit a path for reading under the caller's policy (returns the admitted path).
ReadAdmitter = Callable[[Union[str, Path]], Path]
#: Like :data:`ReadAdmitter`, told which file of the view it admits (``"image"`` / ``"ISF profile"``).
LabelledAdmitter = Callable[[Path, str], Path]

IMAGE_NOT_FOUND = "image_not_found"
ISF_NOT_FOUND = "isf_not_found"


def admit_view_target(path: Path, descriptor: ViewDescriptor,
                      admit: LabelledAdmitter) -> Tuple[Path, Optional[Path]]:
    """``(image, isf or None)`` of the view at *path*, admitted and present.

    *admit* returns the admitted form of a file or raises the caller's refusal.
    """
    image = admit(descriptor.image_path(path), "image")
    profile = descriptor.isf_path(path)
    isf = admit(profile, "ISF profile") if profile else None
    require_file(str(image), param="image_path", label="memory image", code=IMAGE_NOT_FOUND)
    if isf is not None:
        require_file(str(isf), param="isf", label="ISF profile", code=ISF_NOT_FOUND)
    return image, isf


def admit_view_files(view_path: str, admit_read: ReadAdmitter, *,
                     address_space: bool = True) -> Tuple[Path, ViewDescriptor]:
    """Read the descriptor at *view_path* and admit its image (and ISF), which must exist.

    The view path itself is admitted by *admit_read* first. With *address_space*
    (the default) an ``image`` view is refused, since only ``vol`` subprocesses
    can read it; pass ``False`` for a caller that runs ``vol`` on it.
    """
    path, descriptor = read_view_descriptor(str(admit_read(view_path)))
    if address_space:
        require_address_space(descriptor)
    admit_view_target(path, descriptor, lambda file, _what: admit_read(file))
    return path, descriptor
