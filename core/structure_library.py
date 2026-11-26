"""Provide bundled and user-defined descriptions of binary structures."""

import logging
from pathlib import Path
from typing import Dict, List, Optional

from memdiver.core import structure_loader
from memdiver.core.structure_defs import FieldDef, FieldType, StructureDef

logger = logging.getLogger("memdiver.structure_library")


class StructureLibrary:
    """Registry for StructureDef instances."""

    def __init__(self):
        self._structures: Dict[str, StructureDef] = {}

    def register(self, struct_def: StructureDef) -> None:
        self._structures[struct_def.name] = struct_def

    def unregister(self, name: str) -> bool:
        """Remove a structure by name. Returns True if it existed."""
        return self._structures.pop(name, None) is not None

    def get(self, name: str) -> Optional[StructureDef]:
        return self._structures.get(name)

    def list_all(self) -> List[StructureDef]:
        return list(self._structures.values())

    def list_by_protocol(self, protocol: str) -> List[StructureDef]:
        return [s for s in self._structures.values() if s.protocol == protocol]

    def list_by_tag(self, tag: str) -> List[StructureDef]:
        return [s for s in self._structures.values() if tag in s.tags]


# AES key + IV built-ins (generic symmetric crypto)

def _aes_key(name: str, size: int, desc: str) -> StructureDef:
    return StructureDef(
        name=name,
        total_size=size,
        fields=(
            FieldDef("key", FieldType.BYTES, 0, size,
                     description=desc, constraints={"not_zero": True}),
        ),
        protocol="",
        description=desc,
        tags=("crypto", "symmetric", "aes"),
    )


def _aes_iv(name: str, size: int, desc: str) -> StructureDef:
    return StructureDef(
        name=name,
        total_size=size,
        fields=(
            FieldDef("iv", FieldType.BYTES, 0, size, description=desc),
        ),
        protocol="",
        description=desc,
        tags=("crypto", "symmetric", "aes"),
    )


AES_BUILTINS = [
    _aes_key("aes128_key", 16, "AES-128 key (16 bytes)"),
    _aes_key("aes192_key", 24, "AES-192 key (24 bytes)"),
    _aes_key("aes256_key", 32, "AES-256 key (32 bytes)"),
    _aes_iv("aes_gcm_iv", 12, "AES-GCM 96-bit IV/nonce"),
    _aes_iv("aes_cbc_iv", 16, "AES-CBC 128-bit IV"),
]


try:
    from memdiver.core.binary_formats.elf_defs import ELF_DEFS as _ELF_DEFS
except ImportError:
    _ELF_DEFS = []

from memdiver.core.structure_library_tls import TLS_BUILTINS
from memdiver.core.structure_library_ssh import SSH_BUILTINS

_BUILTINS = (
    list(TLS_BUILTINS)
    + list(SSH_BUILTINS)
    + list(AES_BUILTINS)
    + list(_ELF_DEFS)
)

# Names owned by built-ins. User structures may never override these in the
# live singleton, mirroring the collision policy in ``_merge_user_structures``.
_BUILTIN_NAMES = frozenset(s.name for s in _BUILTINS)

_library: Optional[StructureLibrary] = None


def is_builtin_structure(name: str) -> bool:
    """Check whether this name belongs to the bundled structure library."""
    return name in _BUILTIN_NAMES


def _build_builtin_library() -> StructureLibrary:
    """Return a fresh library populated with only the built-in structures."""
    lib = StructureLibrary()
    for s in _BUILTINS:
        lib.register(s)
    return lib


def _merge_user_structures(library: StructureLibrary) -> None:
    """Register user definitions with names absent from the library.

    Log a warning and skip a name collision. If loading the user
    definitions fails, keep the current library.
    """
    try:
        user_structs = structure_loader.load_user_structures(
            structure_loader.DEFAULT_USER_DIR
        )
    except Exception:  # noqa: BLE001 - user data must never break the library
        logger.warning(
            "Failed to load user structures from %s; "
            "continuing with built-ins only",
            structure_loader.DEFAULT_USER_DIR,
            exc_info=True,
        )
        return

    for s in user_structs:
        if library.get(s.name) is not None:
            logger.warning(
                "User structure '%s' collides with an already-registered "
                "structure; skipping (built-ins take precedence)",
                s.name,
            )
            continue
        library.register(s)


def get_structure_library(include_user: bool = True) -> StructureLibrary:
    """Return the shared library with bundled and user definitions.

    Bundled names take precedence. Set *include_user* to false to get
    a fresh library with only the bundled definitions.
    """
    global _library
    if not include_user:
        return _build_builtin_library()
    if _library is None:
        lib = _build_builtin_library()
        _merge_user_structures(lib)
        _library = lib
    return _library


def add_user_structure(struct_def: StructureDef) -> Path:
    """Write a user definition and return the file path.

    Register it in the live library unless the name belongs to a
    bundled definition. A matching user definition is replaced.
    """
    path = structure_loader.save_user_structure(struct_def)
    if struct_def.name in _BUILTIN_NAMES:
        logger.warning(
            "User structure '%s' collides with a built-in; persisted to disk "
            "but not registered (built-ins take precedence)",
            struct_def.name,
        )
    else:
        get_structure_library().register(struct_def)
    return path


def remove_user_structure(
    name: str, directory: Optional[Path] = None
) -> bool:
    """Delete a user definition and return whether its file was removed.

    Remove the live user entry when its file is gone. Keep the
    registered definition if the name belongs to a bundled structure.
    Use the default user directory when *directory* is omitted.
    """
    base = structure_loader.DEFAULT_USER_DIR if directory is None else directory
    base = Path(base)
    path = base / f"{name}.json"
    deleted = False
    try:
        if path.parent.resolve() == base.resolve() and path.is_file():
            path.unlink()
            deleted = True
    except OSError:
        logger.warning(
            "Failed to delete user structure file %s", path, exc_info=True
        )
    if (deleted or not path.exists()) and name not in _BUILTIN_NAMES:
        get_structure_library().unregister(name)
    return deleted
