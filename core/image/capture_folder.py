"""Bounded discovery of whole-memory captures in a folder."""

from itertools import islice
from pathlib import Path

from memdiver.core.image.staging import is_image_archive

MAX_FOLDER_ENTRIES = 1000
MAX_CAPTURE_IMAGES = 32
_IMAGE_SUFFIXES = frozenset({".lime", ".mem", ".vmem", ".avml", ".vmcore"})
_RAW_SUFFIXES = frozenset({".raw", ".bin", ".img", ".dump"})


def capture_images(directory: Path, *, include_ambiguous: bool = False) -> tuple[list[Path], bool]:
    """List candidate memory images directly inside the folder.

    Return the sorted paths and a flag that indicates an inventory limit.
    Set *include_ambiguous* to include raw files without a recognized image
    signature. Skip symlinks, Memory Slice files, and Windows minidumps.
    """
    captures: list[Path] = []
    entries = list(islice(directory.iterdir(), MAX_FOLDER_ENTRIES + 1))
    for child in entries[:MAX_FOLDER_ENTRIES]:
        if child.is_symlink() or not child.is_file():
            continue
        if is_image_archive(child):
            captures.append(child)
            continue
        suffix = child.suffix.lower()
        if suffix not in _IMAGE_SUFFIXES | _RAW_SUFFIXES:
            continue
        try:
            with child.open("rb") as stream:
                header = stream.read(8)
        except OSError:
            # Still show unreadable files explicitly identified as image files.
            header = b""
        if header == b"MEMSLICE" or header.startswith(b"MDMP"):
            continue
        if suffix in _IMAGE_SUFFIXES or header[:4] in (b"LiME", b"EMiL") or include_ambiguous:
            captures.append(child)
    captures.sort()
    return captures[:MAX_CAPTURE_IMAGES], (len(captures) > MAX_CAPTURE_IMAGES
                                           or len(entries) > MAX_FOLDER_ENTRIES)
