"""Build and cache Volatility 3 contexts for memory images.

The cache reuses a context while its image digest, resolved image path,
profile digest, and paging overrides match. Each context holds open
files and Volatility objects. A task worker builds its own context.

Building deliberately does NOT trust vol3's ``LinuxIntelStacker``: on LA57
images it stacks a 4-level layer and every plugin silently returns nothing.
Instead only the *physical* format stackers run (LiME, ELF, AVML, ...), the
KASLR shifts come from vol3's ``find_aslr``, and the paging depth is chosen by
:func:`memdiver.core.image.paging.choose_kernel_layer` (read-back self-test).
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import weakref
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Hashable, Optional

# Aliased (not called directly) so tests can monkeypatch ``context._hash_file``.
from memdiver.core.artifact_util import sha256_streamed as _hash_file
from memdiver.core.constants import memdiver_home
from memdiver.core.image.staging import is_image_archive, staged_image
from memdiver.core.install_hints import missing_package_message
from memdiver.core.service_errors import CapabilityError, ErrorCategory

VOL3_IMAGE_MISSING = missing_package_message("volatility3 (memory-image views)", extra="image")
#: Kernel module name every ImageContext registers its kernel under.
KERNEL_MODULE = "kernel"
#: Symbol table of the registered kernel (addresses masked to the layer's VA width).
KERNEL_TABLE = "kernel_isf"
#: Unmasked table used only while the paging depth is unknown (KASLR + self-test).
PROBE_TABLE = "kernel_isf_probe"


def cache_dir() -> Path:
    """``<memdiver home>/cache/isf`` — ISF files and the image sha256 index."""
    path = memdiver_home() / "cache" / "isf"
    path.mkdir(parents=True, exist_ok=True)
    return path


#: In-process memo of ``file_sha256`` (key = index file + path|size|mtime), so a hot
#: request path does not re-read and re-parse ``sha256_index.json`` per call.
_SHA_MEMO_MAX = 512
_sha_memo: "OrderedDict[str, str]" = OrderedDict()
_sha_lock = threading.Lock()          # guards the memo only (never held while hashing)
_index_lock = threading.Lock()        # serialises read-modify-write of the on-disk index


def file_sha256(path: Path, index_dir: Optional[Path] = None) -> str:
    """Return the SHA-256 digest cached by resolved path, size, and modification time."""
    path = Path(path).resolve()
    stat = path.stat()
    key = f"{path}|{stat.st_size}|{stat.st_mtime_ns}"
    index_file = (index_dir or cache_dir()) / "sha256_index.json"
    memo_key = f"{index_file}|{key}"
    with _sha_lock:
        known = _sha_memo.get(memo_key)
        if known is not None:
            _sha_memo.move_to_end(memo_key)
            return known
    digest = _indexed_digest(index_file, key, path)
    with _sha_lock:
        _sha_memo[memo_key] = digest
        while len(_sha_memo) > _SHA_MEMO_MAX:
            _sha_memo.popitem(last=False)
    return digest


def _indexed_digest(index_file: Path, key: str, path: Path) -> str:
    """The digest stored under *key* in the on-disk index; hash and store it on a miss.

    The (slow) hash runs outside the lock, so a miss never blocks other lookups.
    """
    with _index_lock:
        known = _load_json(index_file).get(key)
    if known is not None:
        return known
    digest = _hash_file(path)
    with _index_lock:
        index = _load_json(index_file)  # re-read: another caller may have added entries
        digest = index.setdefault(key, digest)
        _write_atomic(index_file, json.dumps(index, separators=(",", ":")))
    return digest


def _write_atomic(target: Path, text: str) -> None:
    """Replace ``target`` in one step: a reader sees the old or the new file, never a part."""
    handle, staged = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.", suffix=".tmp")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(text)
        os.replace(staged, target)
    except BaseException:
        Path(staged).unlink(missing_ok=True)
        raise


def _load_json(path: Path) -> Dict[str, str]:
    try:
        return dict(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return {}


def require_volatility3() -> None:
    """Raise the one capability error for a missing Volatility 3."""
    try:
        import volatility3.framework  # noqa: F401
    except ImportError as exc:
        raise CapabilityError(VOL3_IMAGE_MISSING, category=ErrorCategory.UNSUPPORTED) from exc



def require_pakunoda() -> None:
    """Raise the one capability error for a missing pakunoda (``memdiver[image]``)."""
    try:
        import pakunoda  # noqa: F401
    except ImportError as exc:
        raise CapabilityError("pakunoda is not installed (pip install \"memdiver[image]\")",
                              category=ErrorCategory.UNSUPPORTED) from exc

@dataclass
class ImageContext:
    """A vol3 context over one image, optionally with a kernel profile loaded."""

    image_path: Path
    context: Any                        # volatility3 Context
    physical_layer: str
    isf_path: Optional[Path] = None
    kernel_paging: Any = None           # paging.KernelPaging, when a profile is loaded
    #: vol3 contexts are NOT thread-safe, and the cache shares one context across
    #: threads (the web server serves concurrent hex requests). Every vol3 call on
    #: this context — task lookup, process layers, VMA walks, reads — holds this
    #: lock. Unlocked concurrent use was measured to return WRONG answers ("pid not
    #: in task list", a run table one entry short), not just errors.
    lock: Any = field(default_factory=threading.RLock, repr=False, compare=False)

    def __reduce__(self) -> Any:
        raise TypeError("ImageContext holds open vol3 state and is never pickled; "
                        "rebuild it in the worker")

    @property
    def has_kernel(self) -> bool:
        return self.kernel_paging is not None

    @property
    def kernel(self) -> Any:
        """The registered vol3 kernel module."""
        if not self.has_kernel:
            raise CapabilityError("this image view was opened without a kernel profile",
                                  category=ErrorCategory.INVALID_INPUT)
        return self.context.modules[KERNEL_MODULE]

    def canonical_kernel_va(self, address: int) -> int:
        """vol3 object offsets are DE-canonicalized (top bits masked to the VA
        width); every MemDiver kernel_va Location is canonical (``0xff…``/``0xffff…``)."""
        return int(self.context.layers[self.kernel.layer_name].canonicalize(address))

    def describe(self) -> Dict[str, Any]:
        layers = [type(self.context.layers[n]).__name__ for n in _layer_chain(self)]
        return {"physical_layer_chain": layers,
                "kernel": self.kernel_paging.to_dict() if self.has_kernel else None}

    @classmethod
    def build(cls, image_path: Path, isf_path: Optional[Path] = None,
              va_bits_hint: Optional[int] = None,
              dtb: Optional[int] = None) -> "ImageContext":
        """Stack the image's physical layers and, given an ISF, the kernel."""
        if not is_image_archive(image_path):
            return cls._build(image_path, isf_path, va_bits_hint, dtb)
        lease = staged_image(image_path)
        staged = lease.__enter__()
        try:
            # Staged (decompressed) above, outside the vol3 build lock.
            context = cls._build(staged, isf_path, va_bits_hint, dtb)
        except BaseException:
            lease.__exit__(*sys.exc_info())
            raise
        context.image_path = Path(image_path)
        weakref.finalize(context, _release_archive_context, context.context.layers["base"], lease)
        return context

    @classmethod
    def _build(cls, image_path: Path, isf_path: Optional[Path], va_bits_hint: Optional[int],
               dtb: Optional[int]) -> "ImageContext":
        require_volatility3()
        with _VOL3_BUILD_LOCK:
            return cls._build_locked(image_path, isf_path, va_bits_hint, dtb)

    @classmethod
    def _build_locked(cls, image_path: Path, isf_path: Optional[Path],
                      va_bits_hint: Optional[int], dtb: Optional[int]) -> "ImageContext":
        ctx = _new_vol3_context()
        physical = _stack_physical(ctx, Path(image_path))
        image_ctx = cls(Path(image_path), ctx, physical, isf_path)
        if isf_path is not None:
            try:
                image_ctx.kernel_paging = _load_kernel(ctx, physical, Path(isf_path),
                                                       va_bits_hint, dtb)
            except CapabilityError:
                raise
            except Exception as exc:  # noqa: BLE001 - vol3 profile-load / self-test failure
                raise _profile_build_failed(exc, Path(isf_path)) from exc
        return image_ctx



#: Serialises vol3 context builds, as the cache lock used to: vol3 registration
#: and stacking touch process-wide state. Archive staging runs before it.
_VOL3_BUILD_LOCK = threading.RLock()


def _release_archive_context(file_layer: Any, lease: Any) -> None:
    """Close the backing file before another stager can reclaim the slot."""
    try:
        file_layer.destroy()
    finally:
        lease.__exit__(None, None, None)


def _profile_build_failed(exc: BaseException, isf_path: Path) -> CapabilityError:
    """Convert a profile load error into a precondition error.

    ``details.implicated`` names the ISF entries the vol3 message blames, plus every
    vol3-required type the profile lacks when the message is the missing-type one.
    """
    from memdiver.isf.tryloop import (
        _TYPE_NOT_IN_TABLE, implicated_by_error, missing_required_types)
    message = f"{type(exc).__name__}: {exc}"
    mismatch = _profile_os_mismatch(isf_path, message)
    if mismatch is not None:
        return mismatch
    implicated = implicated_by_error(message)
    if _TYPE_NOT_IN_TABLE.search(message):
        known = {i["item"] for i in implicated}
        implicated += [i for i in missing_required_types(isf_path) if i["item"] not in known]
    return CapabilityError(
        f"profile {isf_path.name} cannot be loaded: {message}"[:2000],
        category=ErrorCategory.PRECONDITION, code="profile_build_failed",
        details={"isf": str(isf_path), "implicated": implicated})


#: Code of a profile whose OS (from its ISF metadata) is not the Linux kernel image views read.
PROFILE_OS_MISMATCH = "profile_os_mismatch"


def _profile_os_mismatch(isf_path: Path, message: str) -> Optional[CapabilityError]:
    """A named refusal when the failed profile is not a Linux kernel ISF, else None.

    Only computed after a load failed, so a working Linux profile never pays for the sniff.
    """
    from memdiver.core.image.isf_os import OS_LINUX, OS_WINDOWS, isf_os_family
    os_family = isf_os_family(isf_path)
    if os_family in (None, OS_LINUX):
        return None
    hint = (" Open it as an image view (view 'image') to run Volatility 3 plugins on it with "
            "this ISF; the sibling differential and key discovery extract the selected "
            "processes as .msl slices first."
            if os_family == OS_WINDOWS else "")
    return CapabilityError(
        f"profile {isf_path.name} is a {os_family} kernel profile; MemDiver's image views "
        f"read Linux kernels only.{hint}"[:2000],
        category=ErrorCategory.PRECONDITION, code=PROFILE_OS_MISMATCH,
        details={"isf": str(isf_path), "os": os_family, "vol3_error": message[:500]})


def _new_vol3_context() -> Any:
    import volatility3.framework.automagic  # noqa: F401  (registers stackers)
    import volatility3.framework.layers
    import volatility3.plugins
    from volatility3 import framework

    from memdiver.core.image.vol3_context import new_vol3_context
    framework.require_interface_version(2, 0, 0)
    framework.import_files(sys.modules["volatility3.framework.layers"], True)
    framework.import_files(volatility3.plugins, True)  # Linux symbol extensions
    return new_vol3_context()   # installs the libmagic lock


def _stack_physical(ctx: Any, image_path: Path) -> str:
    """FileLayer + every applicable non-OS stacker (LiME, ELF, AVML, QEMU, ...)."""
    from volatility3 import framework
    from volatility3.framework import interfaces
    from volatility3.framework.automagic.stacker import LayerStacker
    from volatility3.framework.layers import physical
    ctx.config["base.location"] = image_path.resolve().as_uri()
    ctx.add_layer(physical.FileLayer(ctx, "base", "base"))
    stackers = [s for s in framework.class_subclasses(interfaces.automagic.StackerLayerInterface)
                if _is_physical_format_stacker(s)]
    stackers.sort(key=lambda s: getattr(s, "stack_order", 0))
    return LayerStacker.stack_layer(ctx, "base", stack_set=stackers)[0]


#: Package of vol3's physical FORMAT stackers (LiME, ELF, AVML, QEMU, ...). OS
#: stackers live in ``volatility3.framework.automagic`` instead.
_FORMAT_STACKER_PACKAGE = "volatility3.framework.layers."


def _is_physical_format_stacker(stacker: type) -> bool:
    """Return true for a file-format stacker; False for every OS / paging stacker.

    ``class_subclasses`` reflects what has been IMPORTED so far, process-wide:
    the first :func:`_load_kernel` imports ``volatility3.framework.automagic.linux``
    and with it ``LinuxIntelVMCOREINFOStacker`` — whose name does not end in
    ``IntelStacker``. A name filter alone therefore let every LATER image get a
    4-level ``Intel32e`` "primary" layer as its "physical" layer, which broke
    the KASLR scan of an LA57 image opened after a 4-level one (measured: v2b
    then v2c). Selecting by defining package does not depend on import order.
    """
    return (stacker.__module__.startswith(_FORMAT_STACKER_PACKAGE)
            and not stacker.__name__.endswith("IntelStacker"))


def _load_kernel(ctx: Any, physical: str, isf_path: Path,
                 va_bits_hint: Optional[int], dtb: Optional[int]) -> Any:
    from volatility3.framework import contexts
    from volatility3.framework.automagic.linux import LinuxIntelStacker

    from memdiver.core.image.paging import choose_kernel_layer
    _add_symbol_table(ctx, isf_path, PROBE_TABLE)
    kaslr_shift, aslr_shift = LinuxIntelStacker.find_aslr(ctx, PROBE_TABLE, physical)
    # find_aslr registers a throwaway module on the PHYSICAL layer under the same
    # symbol table; vol3's get_module_from_volobj_type would later pick it (e.g.
    # VMA file names then fail in vfsmount._get_real_mnt). Drop it.
    for stray in list(ctx.modules.get_modules_by_symbol_tables(PROBE_TABLE)):
        del ctx.modules[stray]
    paging = choose_kernel_layer(ctx, physical, PROBE_TABLE, kaslr_shift, aslr_shift,
                                 dtb=dtb, va_bits_hint=va_bits_hint)
    # The kernel's table masks symbol addresses to the chosen layer's VA width,
    # as vol3's own LinuxSymbolFinder automagic does. Unmasked (canonical
    # 0xffffffff8...) symbols make vol3 code that canonicalizes symbol + offset
    # overflow 64 bits — linux.psscan failed with struct.error on alma-9.
    # The mask needs the depth, so the probe table above stays unmasked.
    _add_symbol_table(ctx, isf_path, KERNEL_TABLE,
                      symbol_mask=ctx.layers[paging.layer_name].address_mask)
    ctx.symbol_space.remove(PROBE_TABLE)
    contexts.Module.create(ctx, KERNEL_MODULE, paging.layer_name, aslr_shift,
                           symbol_table_name=KERNEL_TABLE)
    return paging


def _add_symbol_table(ctx: Any, isf_path: Path, name: str, symbol_mask: int = 0) -> None:
    from volatility3.framework.symbols.linux import LinuxKernelIntermedSymbols
    config_path = f"temporary.{name}"
    # Into the context config BEFORE construction, like vol3's symbol finder:
    # the table's format delegate copies its config branch at construction, so
    # the constructor's own ``symbol_mask`` argument never reaches it.
    ctx.config[f"{config_path}.symbol_mask"] = symbol_mask
    ctx.symbol_space.append(LinuxKernelIntermedSymbols(
        ctx, config_path, name=name, isf_url=isf_path.resolve().as_uri(),
        symbol_mask=symbol_mask))


def _layer_chain(image_ctx: ImageContext) -> list:
    name: Optional[str] = image_ctx.physical_layer
    chain = []
    while name:
        chain.append(name)
        deps = image_ctx.context.layers[name].dependencies
        name = deps[0] if deps else None
    return chain


class ImageContextCache:
    """Thread-safe LRU of :class:`ImageContext` keyed by (image sha, profile sha, ...).

    Builds are single-flight PER KEY: requests for the key being built wait for it,
    while lookups and builds of other keys proceed (a multi-GB archive staging no
    longer blocks every other image request behind the cache lock).
    """

    def __init__(self, maxsize: int = 4) -> None:
        self._maxsize = maxsize
        self._items: "OrderedDict[Hashable, ImageContext]" = OrderedDict()
        self._building: Dict[Hashable, threading.Lock] = {}
        self._lock = threading.Lock()

    def _cached(self, key: Hashable) -> Optional[ImageContext]:
        if key in self._items:
            self._items.move_to_end(key)
            return self._items[key]
        return None

    def get_or_build(self, key: Hashable, build: Callable[[], ImageContext], *,
                     evict_before_build: bool = False) -> ImageContext:
        with self._lock:
            hit = self._cached(key)
            if hit is not None:
                return hit
            if (evict_before_build and key not in self._building
                    and len(self._items) >= self._maxsize):
                self._items.popitem(last=False)
            gate = self._building.setdefault(key, threading.Lock())
        with gate:   # never build the same image twice
            with self._lock:
                hit = self._cached(key)
            if hit is not None:
                return hit
            built = build()
            with self._lock:
                self._items[key] = built
                self._building.pop(key, None)
                while len(self._items) > self._maxsize:
                    self._items.popitem(last=False)
            return built

    def clear(self) -> None:
        with self._lock:
            self._items.clear()

    def __len__(self) -> int:
        return len(self._items)


_CACHE = ImageContextCache()
_ARCHIVE_CACHE = ImageContextCache(maxsize=1)


def get_image_context(image_path: Path, image_sha: str, isf_path: Optional[Path] = None,
                      isf_sha: Optional[str] = None, va_bits_hint: Optional[int] = None,
                      dtb: Optional[int] = None) -> ImageContext:
    """The cached context for this (image, profile, paging override)."""
    # The resolved path is part of the key: a stale or hand-edited sha in a
    # descriptor must never hand back ANOTHER image's context.
    key = (image_sha, str(Path(image_path).resolve()), isf_sha if isf_path else None,
           va_bits_hint, dtb)
    archived = is_image_archive(Path(image_path))
    cache = _ARCHIVE_CACHE if archived else _CACHE
    if archived and file_sha256(image_path) != image_sha:
        raise CapabilityError("The compressed capture changed since the view was saved",
                              category=ErrorCategory.PRECONDITION, code="view_capture_mismatch")
    return cache.get_or_build(
        key, lambda: ImageContext.build(image_path, isf_path, va_bits_hint, dtb),
        evict_before_build=archived)


def image_context_for(descriptor: Any, descriptor_path: Path) -> ImageContext:
    """The cached :class:`ImageContext` a ``.mdview`` descriptor's views are read through."""
    from memdiver.core.image.view_descriptor import require_address_space
    require_address_space(descriptor)
    isf = descriptor.isf_path(descriptor_path)
    paging = descriptor.paging
    return get_image_context(
        descriptor.image_path(descriptor_path), descriptor.image_sha256, isf,
        descriptor.profile.sha256 if descriptor.profile and descriptor.profile.sha256
        else (file_sha256(isf) if isf else None),
        paging.va_bits if paging else None, paging.pgd_phys if paging else None)


def adapter_for(descriptor: Any, descriptor_path: Path) -> Any:
    """Layer adapter for a ``.mdview`` descriptor (default factory of Vol3LayerSource)."""
    from memdiver.core.image.adapters import adapter_for_view
    return adapter_for_view(image_context_for(descriptor, descriptor_path), descriptor)
