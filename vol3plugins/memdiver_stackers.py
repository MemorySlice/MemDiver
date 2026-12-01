"""Add Memory Slice stacking and a Linux LA57 fallback to Volatility 3.

Stock vol loads this module from its plugin path. The Memory Slice
stacker checks the file magic before loading the stream and
virtual-address layers.

For x86-64 Linux builds without native LA57 support, the fallback
tests the stock four-level layer against kernel landmarks. It tries
a five-level layer when the landmarks fail or the kernel indicates
LA57. It keeps the five-level layer only if it can read the
landmarks.

Use the same plugin directory when replaying a saved configuration
that names an LA57 class. A spawned scan worker needs the MemDiver
package to reconstruct its layer from a pickle.
"""

import logging
import sys
from typing import Any, Dict, Optional, Type

from volatility3.framework import constants, exceptions, interfaces
from volatility3.framework.layers import intel

vollog = logging.getLogger(__name__)

#: The one module name the LA57 layer classes answer to (see the module docstring).
CANONICAL_MODULE = "volatility3.plugins.memdiver_stackers"
#: The name MemDiver imports this file under; always importable, so pickles point here.
MEMDIVER_MODULE = "memdiver.vol3plugins.memdiver_stackers"
#: Kernel variable that holds 1 when the kernel booted with 5-level paging (>= 4.17).
L5_FLAG_SYMBOL = "__pgtable_l5_enabled"

#: First 8 bytes of every Memory Slice file (MSL spec 3.1).
MSL_MAGIC = b"MEMSLICE"


def _starts_with(layer: interfaces.layers.DataLayerInterface, magic: bytes) -> bool:
    """Whether ``layer`` holds ``magic`` at offset 0."""
    try:
        return layer.read(0, len(magic)) == magic
    except exceptions.InvalidAddressException:
        return False


class MslStacker(interfaces.automagic.StackerLayerInterface):
    """Stack stream and process address layers over a Memory Slice file.

    A file with other magic is left to the next stacker. The layers use
    the MemDiver reader when available. The standard-library reader can
    handle plaintext, uncompressed captures without MemDiver.
    """

    stack_order = 10

    @classmethod
    def stack(
        cls,
        context: interfaces.context.ContextInterface,
        layer_name: str,
        progress_callback: constants.ProgressCallback = None,
    ) -> Optional[interfaces.layers.DataLayerInterface]:
        if not _starts_with(context.layers[layer_name], MSL_MAGIC):
            return None
        from . import msl_layer

        join = interfaces.configuration.path_join
        vas_name = context.layers.free_layer_name("MslVasLayer")
        context.config[join(vas_name, "base_layer")] = layer_name
        context.add_layer(msl_layer.MslVasLayer(context, vas_name, vas_name))

        top_name = context.layers.free_layer_name("MslLayer")
        context.config[join(top_name, "base_layer")] = vas_name
        return msl_layer.MslLayer(context, top_name, top_name)


# --------------------------------------------------------------------------- LA57 fallback


class _PortablePickle:
    """A pickle a spawned worker without this plugin directory can load (see the docstring)."""

    def __reduce__(self) -> Any:
        # (factory, args, state): pickle restores ``__dict__`` after the factory returns.
        return (_rebuild_layer, (type(self).__name__,), self.__dict__.copy())


class Intel32eLA57(_PortablePickle, intel.Intel32e):
    """``Intel32e`` with LA57: a fifth 9-bit level on top, 57-bit virtual addresses.

    Every derived value (``maximum_address``, ``address_mask``, canonicalisation and the
    walk) follows from ``_maxvirtaddr`` and ``_structure``; MemDiver's
    ``core/image/paging.py`` (``LinuxIntel5Level``) defines the same table in-process.
    """

    _maxvirtaddr = 57
    _structure = [("page map layer 5", 9, False)] + list(intel.Intel32e._structure)


#: 4-level class the stock stackers build (exact type) -> its 5-level twin.
LA57_TWIN: Dict[Type[intel.Intel], Type[intel.Intel]] = {intel.Intel32e: Intel32eLA57}

#: ``None`` on older volatility3 trees (e.g. the 2.x arm64 fork the dmcrypt and wireguard
#: tests drive), which have no ``LinuxIntel32e``; this file must still load there.
_LINUX_INTEL32E: Optional[Type[intel.Intel]] = getattr(intel, "LinuxIntel32e", None)

if _LINUX_INTEL32E is not None:

    class LinuxIntel32eLA57(_PortablePickle, _LINUX_INTEL32E):  # type: ignore[misc,valid-type]
        """``LinuxIntel32e`` with LA57. Keeps the 46-bit PFN mask it inherits.

        As upstream PR #1991 argues for its ``LinuxIntel32e_LA57``: ``__PHYSICAL_MASK_SHIFT``
        is 52 on 5-level kernels, but the AMD SME C-bit or the Intel TDX shared bit can sit
        at bit 51, and a 52-bit mask would read it as part of the PFN.
        """

        _maxvirtaddr = 57
        _structure = Intel32eLA57._structure

    LA57_TWIN[_LINUX_INTEL32E] = LinuxIntel32eLA57

#: The upstream 5-level class; when the running volatility3 has it, this fallback is off.
UPSTREAM_LA57_CLASS = "LinuxIntel32e_LA57"


def upstream_supports_la57() -> bool:
    """Whether the running volatility3 stacks 5-level layers itself (PR #1991 or later)."""
    return hasattr(intel, UPSTREAM_LA57_CLASS)


def reads_kernel_back(layer: interfaces.layers.DataLayerInterface, table: Any,
                      aslr_shift: int) -> bool:
    """Check whether the layer reads the expected kernel landmark bytes.

    Require ``linux_banner`` to start with ``Linux version``. If the symbol
    table includes both ``init_task`` and the ``task_struct`` type, also
    require the task name to start with ``swapper``.
    """
    checks = [("linux_banner", 0, b"Linux version")]
    if "init_task" in table.symbols and "task_struct" in table.types:
        comm = table.get_type("task_struct").relative_child_offset("comm")
        checks.append(("init_task", comm, b"swapper"))
    for symbol, delta, expected in checks:
        if symbol not in table.symbols:
            return False
        va = table.get_symbol(symbol).address + aslr_shift + delta
        try:
            if layer.read(va, len(expected), pad=False) != expected:
                return False
        except exceptions.InvalidAddressException:
            return False
    return True


def l5_flag_set(layer: interfaces.layers.DataLayerInterface, table: Any,
                aslr_shift: int) -> bool:
    """Test whether the layer reads a nonzero value for ``__pgtable_l5_enabled``.

    Return false if the symbol is absent or its address is unreadable.
    """
    if L5_FLAG_SYMBOL not in table.symbols:
        return False
    va = table.get_symbol(L5_FLAG_SYMBOL).address + aslr_shift
    try:
        return int.from_bytes(layer.read(va, 4, pad=False), "little") != 0
    except exceptions.InvalidAddressException:
        return False


def _kernel_table(context: interfaces.context.ContextInterface,
                  layer: interfaces.layers.DataLayerInterface) -> Optional[Any]:
    """Find the loaded symbol table for the layer's Linux banner.

    Look up the banner's ISF location and match it against the existing
    tables. Return None if there is no match.
    """
    from volatility3.framework.automagic import symbol_cache

    banner = layer.config.get("kernel_banner", None)
    if not banner:
        return None
    location = symbol_cache.load_cache_manager().find_location(
        banner.encode("latin-1"), "linux")
    if not location:
        return None
    for name in context.symbol_space:
        table = context.symbol_space[name]
        if table.config.get("isf_url", None) == location:
            return table
    return None


def _build_twin(context: interfaces.context.ContextInterface,
                layer: interfaces.layers.DataLayerInterface,
                twin_class: Type[intel.Intel]) -> interfaces.layers.DataLayerInterface:
    """Build a parallel ``twin_class`` layer using a copy of ``layer``'s configuration."""
    join = interfaces.configuration.path_join
    parent_path = layer.config_path.rpartition(".")[0]
    name = context.layers.free_layer_name("IntelLayerLA57")
    config_path = join(parent_path, name) if parent_path else name
    context.config.merge(config_path, layer.config)
    return twin_class(context, config_path=config_path, name=name,
                      metadata={"os": "Linux"})


class LinuxLA57IntelStacker(interfaces.automagic.StackerLayerInterface):
    """Replace a 4-level Linux layer when the fallback validates a 5-level walk.

    Try five levels when the current walk fails the landmark check or when
    the kernel flag indicates LA57. Use the new layer if its walk passes.

    The name ends in ``IntelStacker`` on purpose: MemDiver's in-process stacking
    (``core/image/context.py``) skips those stackers and picks the depth itself.
    """

    stack_order = 36  # after LinuxIntelStacker (35) and LinuxIntelVMCOREINFOStacker (34)
    exclusion_list = ["mac", "windows"]

    @classmethod
    def stack(
        cls,
        context: interfaces.context.ContextInterface,
        layer_name: str,
        progress_callback: constants.ProgressCallback = None,
    ) -> Optional[interfaces.layers.DataLayerInterface]:
        layer = context.layers[layer_name]
        twin_class = LA57_TWIN.get(type(layer))
        if twin_class is None or upstream_supports_la57():
            return None
        table = _kernel_table(context, layer)
        if table is None:
            vollog.debug("LA57 fallback: no kernel symbol table for %s", layer_name)
            return None
        aslr_shift = layer.config.get("kernel_virtual_offset", 0) or 0
        four_level_reads = reads_kernel_back(layer, table, aslr_shift)
        if four_level_reads and not l5_flag_set(layer, table, aslr_shift):
            return None
        twin = _build_twin(context, layer, twin_class)
        if not reads_kernel_back(twin, table, aslr_shift):
            vollog.debug("LA57 fallback: 5-level walk does not read the kernel back at DTB %#x",
                         layer.config.get("page_map_offset", 0))
            return None
        vollog.info("LA57 fallback: kernel runs 5-level paging; stacked %s on %s",
                    twin_class.__name__, layer_name)
        return twin


def _rebuild_layer(class_name: str) -> Any:
    """Unpickle an LA57 layer (see "Pickling" in the docstring); pickle restores its state."""
    cls = LA57_CLASSES[class_name]
    return object.__new__(cls)


#: The LA57 layer classes by name, for :func:`_rebuild_layer`.
LA57_CLASSES: Dict[str, Type[intel.Intel]] = {cls.__name__: cls for cls in LA57_TWIN.values()}


def _adopt_canonical_name() -> None:
    """Publish the class path that stock vol writes into saved configurations.

    Keep the rebuild function importable through the MemDiver package
    for workers that unpickle an LA57 layer.
    """
    for layer_class in LA57_TWIN.values():
        layer_class.__module__ = CANONICAL_MODULE
    _rebuild_layer.__module__ = MEMDIVER_MODULE
    owner = sys.modules.setdefault(CANONICAL_MODULE, sys.modules[__name__])
    sys.modules[__name__] = owner


_adopt_canonical_name()
