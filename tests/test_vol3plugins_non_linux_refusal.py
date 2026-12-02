"""Every MemDiver vol3 plugin refuses a non-Linux (Windows) kernel image by name.

On a Windows full image the process plugins used to say "no kernel was identified"
(misleading), ``memdiver.sibling_diff`` loaded the Windows ISF as a Linux profile and
``memdiver.page_sharing`` crashed on ``init_task: Unknown symbol``. One detector
(:func:`process_scope.kernel_os`) now drives one refusal code, ``non_linux_kernel``.
Since the Windows ``--pid`` adapter (``windows_scope``), only the plugins that need Linux
tasks and their page frames (``page_sharing``, ``sibling_diff``) keep that refusal; the
per-process plugins dispatch to the adapter instead (never to the Linux task walk).

The fake contexts reproduce the two shapes a real Win10 x64 raw image produces under vol
2.27.0 / 2.28.2: an OPTIONAL kernel requirement is left unbuilt (only ``kernel.layer_name``
names a ``WindowsIntel32e`` layer whose ``os`` metadata is ``Unknown``); a MANDATORY one is
built with the Windows symbol table (``PsActiveProcessHead``, no ``init_task``).
"""
import logging
from types import SimpleNamespace

import pytest

pytest.importorskip("volatility3")

from volatility3.framework import exceptions  # noqa: E402

from memdiver.vol3plugins.memdiver import discover as DI  # noqa: E402
from memdiver.vol3plugins.memdiver import extract as EX  # noqa: E402
from memdiver.vol3plugins.memdiver import keyscan as KS  # noqa: E402
from memdiver.vol3plugins.memdiver import page_sharing as PS  # noqa: E402
from memdiver.vol3plugins.memdiver import process_scope  # noqa: E402
from memdiver.vol3plugins.memdiver import sibling_diff as SD  # noqa: E402
from memdiver.vol3plugins.memdiver import ssh as SSH  # noqa: E402
from memdiver.vol3plugins.memdiver import ssh_hostkeys as HK  # noqa: E402
from memdiver.vol3plugins.memdiver import wireguard_go as WG  # noqa: E402

CODE = process_scope.NON_LINUX_KERNEL


# --------------------------------------------------------------------------- fakes


class WindowsMixin(object):
    """Named like vol's ``layers.intel.WindowsMixin`` (the detector matches the MRO by name)."""


class LinuxMixin(object):
    """Named like vol's ``layers.intel.LinuxMixin``."""


class FakeWindowsIntel32e(WindowsMixin):
    dependencies = []
    config = {}

    def __init__(self, os_value="Unknown"):
        self.metadata = {"os": os_value}


class FakeLinuxIntel32e(LinuxMixin):
    dependencies = []
    config = {}
    metadata = {"os": "Unknown"}


class FakeSymbolTable(object):
    def __init__(self, *symbols):
        self.symbols = set(symbols)
        self.config = {}

    def get_symbol(self, name):
        if name not in self.symbols:
            raise exceptions.SymbolError(name, "fake", "Unknown symbol: %s" % name)
        return SimpleNamespace(address=0x1000)


def windows_unbuilt_kernel():
    """Optional kernel requirement: no module, only the stacked Windows layer."""
    context = SimpleNamespace(layers={"layer_name": FakeWindowsIntel32e()}, modules={},
                              symbol_space={})
    return context, {"kernel": False, "kernel.layer_name": "layer_name"}


def windows_built_kernel():
    """Mandatory kernel requirement: a module over the Windows symbol table, layer silent."""
    plain_layer = SimpleNamespace(metadata={"os": "Unknown"}, dependencies=[], config={})
    context = SimpleNamespace(
        layers={"layer_name": plain_layer},
        modules={"kernel": SimpleNamespace(layer_name="layer_name", symbol_table_name="st")},
        symbol_space={"st": FakeSymbolTable("PsActiveProcessHead", "KdVersionBlock")})
    return context, {"kernel": "kernel"}


SHAPES = {"unbuilt": windows_unbuilt_kernel, "built": windows_built_kernel}


def _plugin(cls, config, context):
    """``cls`` without a vol config tree (the same trick as the per-plugin tests)."""
    sub = type("_" + cls.__name__, (cls,), {
        "__init__": lambda self, cfg, ctx: setattr(self, "_t", (cfg, ctx)),
        "config": property(lambda self: self._t[0]),
        "context": property(lambda self: self._t[1])})
    return sub(config, context)


def _rows(grid):
    rows = []
    grid.populate(lambda node, acc: rows.append(tuple(node.values)) or True, None)
    return rows


# --------------------------------------------------------------------------- the detector


def test_layer_os_reads_published_metadata_first():
    context = SimpleNamespace(layers={"l": SimpleNamespace(metadata={"os": "Windows"})})
    assert process_scope.layer_os(context, "l") == "windows"


def test_layer_os_falls_back_to_the_os_mixin_when_metadata_says_unknown():
    context = SimpleNamespace(layers={"w": FakeWindowsIntel32e(), "x": FakeLinuxIntel32e(),
                                      "f": SimpleNamespace(metadata={"os": "Unknown"})})
    assert process_scope.layer_os(context, "w") == "windows"
    assert process_scope.layer_os(context, "x") == "linux"
    assert process_scope.layer_os(context, "f") is None
    assert process_scope.layer_os(context, "missing") is None


def test_vol_still_names_its_os_mixins_as_the_detector_expects():
    from volatility3.framework.layers import intel

    windows = set(c.__name__ for c in intel.WindowsIntel32e.__mro__)
    linux = set(c.__name__ for c in intel.LinuxIntel32e.__mro__)
    assert "WindowsMixin" in windows and "LinuxMixin" not in windows
    assert "LinuxMixin" in linux and "WindowsMixin" not in linux


def test_symbol_table_os_by_marker_symbol():
    context = SimpleNamespace(symbol_space={"w": FakeSymbolTable("PsActiveProcessHead"),
                                            "l": FakeSymbolTable("init_task"),
                                            "n": FakeSymbolTable()})
    assert process_scope.symbol_table_os(context, "w") == "windows"
    assert process_scope.symbol_table_os(context, "l") == "linux"
    assert process_scope.symbol_table_os(context, "n") is None
    assert process_scope.symbol_table_os(context, "missing") is None


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_kernel_os_identifies_both_windows_shapes(shape):
    context, config = SHAPES[shape]()
    assert process_scope.kernel_os(context, config) == "windows"


def test_kernel_os_linux_and_unknown():
    linux = SimpleNamespace(layers={"kl": FakeLinuxIntel32e()},
                            modules={"kernel": SimpleNamespace(layer_name="kl",
                                                               symbol_table_name="st")},
                            symbol_space={"st": FakeSymbolTable("init_task")})
    assert process_scope.kernel_os(linux, {"kernel": "kernel"}) == "linux"
    bare = SimpleNamespace(layers={"b": SimpleNamespace(metadata={})}, modules={},
                           symbol_space={})
    assert process_scope.kernel_os(bare, {"primary": "b"}) is None


def test_non_linux_refusal_is_none_for_linux_msl_and_unidentified():
    linux = SimpleNamespace(layers={"kl": FakeLinuxIntel32e()}, modules={}, symbol_space={})
    assert process_scope.non_linux_refusal(linux, {"kernel.layer_name": "kl"}) is None
    msl = SimpleNamespace(layers={"m": SimpleNamespace(metadata={"msl": True, "os": "Windows"})},
                          modules={}, symbol_space={})
    assert process_scope.non_linux_refusal(msl, {"primary": "m"}) is None
    bare = SimpleNamespace(layers={"b": SimpleNamespace(metadata={})}, modules={},
                           symbol_space={})
    assert process_scope.non_linux_refusal(bare, {"primary": "b"}) is None


def test_refusal_detail_is_honest_and_points_at_the_windows_path():
    context, config = windows_unbuilt_kernel()
    code, detail = process_scope.non_linux_refusal(context, config)
    assert code == "non_linux_kernel"
    assert detail.startswith("Windows kernel image: ")
    assert "minidump" in detail and "memdiver import" in detail and ".msl" in detail
    assert "no kernel was identified" not in detail
    detail.encode("ascii")  # plain ASCII: vol's CSV / logging never mangle it


def test_mac_kernel_points_at_a_msl_slice_not_a_minidump():
    context = SimpleNamespace(layers={"m": SimpleNamespace(metadata={"os": "Mac"})},
                              modules={}, symbol_space={})
    code, detail = process_scope.non_linux_refusal(context, {"kernel.layer_name": "m"})
    assert code == CODE and detail.startswith("macOS kernel image: ")
    assert "minidump" not in detail


# --------------------------------------------------------------------------- every plugin


#: (plugin class, extra config): the plugins that still refuse a Windows image.
ROW_PLUGINS = {
    "sibling_diff": (SD.SiblingDiff, {"comm": ["sshd.exe"]}),
    "page_sharing": (PS.PageSharing, {"comm": ["sshd.exe"]}),
}
#: The row plugins that read a Windows process through the ``--pid`` adapter.
WINDOWS_ROW_PLUGINS = {
    "extract": (EX.Extract, {"pid": [9212], "out_dir": "unused"}),
    "discover": (DI.Discover, {"comm": ["sshd.exe"]}),
    "keyscan": (KS.KeyScan, {"pid": [9212]}),
    "ssh_hostkeys": (HK.SSHHostKeys, {}),
}


def _named(row):
    """The row names ``non_linux_kernel`` as its code (own column, or ``code: detail``)."""
    values = [v for v in row if isinstance(v, str)]
    return CODE in values or any(v.startswith(CODE + ": ") for v in values)


@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize("name", sorted(ROW_PLUGINS))
def test_row_plugin_refuses_a_windows_image_by_name(name, shape, monkeypatch):
    cls, extra = ROW_PLUGINS[name]
    context, config = SHAPES[shape]()
    walked = []
    monkeypatch.setattr(process_scope, "selected_tasks",
                        lambda *a, **k: walked.append(a) or [])
    rows = _rows(_plugin(cls, dict(config, **extra), context).run())
    assert len(rows) == 1 and _named(rows[0]), rows
    assert "refused" in rows[0]
    assert not walked  # refused before any Linux task walk (init_task)


def _windows_adapter(monkeypatch):
    """The adapter with a resolvable kernel and no matching process; records its calls."""
    from memdiver.vol3plugins.memdiver import windows_scope

    calls = []
    monkeypatch.setattr(windows_scope, "build_kernel", lambda context, layer: "kmod")
    monkeypatch.setattr(windows_scope, "windows_targets",
                        lambda *args: calls.append(args[1:4]) or [])
    monkeypatch.setattr(process_scope, "selected_tasks", lambda *a, **k: pytest.fail("linux"))
    return calls


@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize("name", sorted(WINDOWS_ROW_PLUGINS))
def test_row_plugin_reads_a_windows_image_through_the_adapter(name, shape, monkeypatch):
    cls, extra = WINDOWS_ROW_PLUGINS[name]
    context, config = SHAPES[shape]()
    calls = _windows_adapter(monkeypatch)
    rows = _rows(_plugin(cls, dict(config, **extra), context).run())
    assert len(calls) == 1 and not any(_named(row) for row in rows), rows


@pytest.mark.parametrize("name", sorted(WINDOWS_ROW_PLUGINS))
def test_row_plugin_names_unresolved_windows_symbols(name, monkeypatch):
    from memdiver.vol3plugins.memdiver import windows_scope

    cls, extra = WINDOWS_ROW_PLUGINS[name]
    context, config = windows_unbuilt_kernel()
    monkeypatch.setattr(windows_scope, "build_kernel", lambda context, layer: None)
    rows = _rows(_plugin(cls, dict(config, **extra), context).run())
    values = [v for v in rows[0] if isinstance(v, str)] if len(rows) == 1 else []
    assert "refused" in values, rows
    assert any(v == "no_kernel" or v.startswith("no_kernel: ") for v in values), rows


@pytest.mark.parametrize("shape", sorted(SHAPES))
@pytest.mark.parametrize("cls,label", [(SSH.SSHKeys, "memdiver.ssh"),
                                       (WG.WireGuardGo, "memdiver.wireguard_go")])
def test_process_scope_plugin_reads_a_windows_image_through_the_adapter(cls, label, shape,
                                                                        caplog, monkeypatch):
    context, config = SHAPES[shape]()
    calls = _windows_adapter(monkeypatch)
    with caplog.at_level(logging.ERROR, logger=process_scope.vollog.name):
        assert process_scope.targets(context, config, label, lambda comm: True) == []
        # SSHKeys' flat table (its default ``--view sessions`` always prints a summary node).
        flat = {"view": "rows"} if cls is SSH.SSHKeys else {}
        rows = _rows(_plugin(cls, dict(config, **flat), context).run())
    assert rows == [] and len(calls) == 2
    assert "refused" not in caplog.text


def test_linux_image_without_symbols_keeps_its_no_kernel_refusal(caplog):
    """No identified OS (bare layer, no module) still gets the old ``no_kernel`` wording."""
    context = SimpleNamespace(layers={"b": SimpleNamespace(metadata={})}, modules={},
                              symbol_space={})
    with caplog.at_level(logging.ERROR, logger=process_scope.vollog.name):
        assert process_scope.targets(context, {"primary": "b"}, "memdiver.ssh",
                                     lambda comm: True) == []
    assert "no kernel was identified" in caplog.text and CODE not in caplog.text


def test_detector_imports_no_windows_plugin():
    """Detection is by layer class / symbol name: ``process_scope`` never imports a
    ``volatility3.plugins.windows`` module (vol3plugins rule; keeps ``vol -h`` fast)."""
    import inspect

    assert "plugins.windows" not in inspect.getsource(process_scope)
