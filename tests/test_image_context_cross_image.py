"""Two images of the same kernel opened in ONE process must not contaminate each other.

Regression: the first kernel build imported ``volatility3.framework.automagic.linux``,
registering ``LinuxIntelVMCOREINFOStacker``; its name escaped the ``*IntelStacker``
filter, so every later image got a 4-level ``Intel32e`` layer as its "physical"
layer and an LA57 image opened after a 4-level one failed its KASLR scan.

The corpus test needs ``MEMDIVER_SECRETS_CORPUS`` (the acquired-secrets capture dir
holding v2b and v2c); it skips otherwise. The stacker-selection tests are synthetic.
"""

import os
from pathlib import Path

import pytest

pytest.importorskip("volatility3.framework")

from memdiver.core.image import context as image_context  # noqa: E402

_CORPUS = os.environ.get("MEMDIVER_SECRETS_CORPUS", "")
CAPTURE_DIR = Path(_CORPUS) if _CORPUS else Path("/nonexistent")
STEMS = {
    "v2b": ("ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic", 48),
    "v2c": ("ubuntu-24.04-secrets-x86-la57-v2c_6.8.0-136-generic", 57),
}


def _stem_present(stem: str) -> bool:
    return all((CAPTURE_DIR / f"{stem}{ext}").is_file() for ext in (".lime", ".isf.json"))


def test_os_stackers_are_never_physical_stackers_even_after_linux_automagic_import():
    from volatility3 import framework
    from volatility3.framework import interfaces
    from volatility3.framework.automagic import linux  # the import the kernel build does

    image_context._new_vol3_context()
    selected = {s for s in framework.class_subclasses(interfaces.automagic.StackerLayerInterface)
                if image_context._is_physical_format_stacker(s)}
    names = {s.__name__ for s in selected}
    assert linux.LinuxIntelVMCOREINFOStacker not in selected
    assert linux.LinuxIntelStacker not in selected
    assert "LimeStacker" in names and "Elf64Stacker" in names


@pytest.mark.parametrize("module,name,expected", [
    ("volatility3.framework.layers.lime", "LimeStacker", True),
    ("volatility3.framework.layers.elf", "Elf64Stacker", True),
    ("volatility3.framework.automagic.linux", "LinuxIntelVMCOREINFOStacker", False),
    ("volatility3.framework.automagic.windows", "WindowsIntelStacker", False),
    ("volatility3.framework.layers.made_up", "SomeIntelStacker", False),
    ("thirdparty.plugin", "ExoticStacker", False),
])
def test_physical_stacker_selection_is_by_defining_package(module, name, expected):
    fake = type(name, (), {"__module__": module})
    assert image_context._is_physical_format_stacker(fake) is expected


@pytest.mark.skipif(not all(_stem_present(s) for s, _ in STEMS.values()),
                    reason="set MEMDIVER_SECRETS_CORPUS to the capture dir holding v2b and v2c")
def test_v2b_then_v2c_then_v2b_each_read_their_own_kernel():
    """Build each context directly and read its own kernel, including the final reopen."""
    for image in ("v2b", "v2c", "v2b"):
        stem, va_bits = STEMS[image]
        ctx = image_context.ImageContext.build(CAPTURE_DIR / f"{stem}.lime",
                                               CAPTURE_DIR / f"{stem}.isf.json")
        assert type(ctx.context.layers[ctx.physical_layer]).__name__ == "LimeLayer", image
        assert ctx.kernel_paging.va_bits == va_bits, image
        kernel = ctx.kernel
        banner_va = kernel.get_symbol("linux_banner").address + kernel.offset
        banner = ctx.context.layers[kernel.layer_name].read(banner_va, 64, pad=False)
        assert banner.startswith(b"Linux version 6.8.0-"), (image, banner)
