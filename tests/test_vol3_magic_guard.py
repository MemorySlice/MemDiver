"""Regression: concurrent vol3 context builds must not race libmagic (backend SIGTRAP).

vol3 sniffs every file it opens with ``magic.detect_from_fobj``; python-magic's
compat layer shares two global ``magic_t`` handles with no lock. Two concurrent
``GET /api/image/probe`` requests corrupted libmagic's heap and killed the web
backend (``BUG IN CLIENT OF LIBMALLOC`` -> SIGTRAP). See
``memdiver.core.image.vol3_magic_guard``.
"""

from __future__ import annotations

import os
import threading
import time
import types
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from memdiver.core.image import vol3_magic_guard
from memdiver.core.image.vol3_magic_guard import guard_module, install_magic_lock

THREADS = 8


class _NonReentrantHandle:
    """Stands in for a libmagic handle: records how many callers are inside at once."""

    def __init__(self) -> None:
        self.inside = 0
        self.max_inside = 0
        self._count_lock = threading.Lock()

    def detect_from_fobj(self, fobj: object) -> str:
        with self._count_lock:
            self.inside += 1
            self.max_inside = max(self.max_inside, self.inside)
        time.sleep(0.01)
        with self._count_lock:
            self.inside -= 1
        return "data"


def _fake_magic_module(handle: _NonReentrantHandle) -> types.ModuleType:
    module = types.ModuleType("fake_magic")
    module.detect_from_fobj = handle.detect_from_fobj  # type: ignore[attr-defined]
    return module


def _hammer(module: types.ModuleType) -> None:
    barrier = threading.Barrier(THREADS)

    def call(_: int) -> str:
        barrier.wait()
        return module.detect_from_fobj(None)

    with ThreadPoolExecutor(THREADS) as pool:
        assert list(pool.map(call, range(THREADS))) == ["data"] * THREADS


def test_unguarded_fake_handle_does_overlap():
    """Control: the fake detects overlap, so the guarded test below is meaningful."""
    handle = _NonReentrantHandle()
    _hammer(_fake_magic_module(handle))
    assert handle.max_inside > 1


def test_guard_module_serialises_detection():
    handle = _NonReentrantHandle()
    module = _fake_magic_module(handle)
    guard_module(module)
    _hammer(module)
    assert handle.max_inside == 1


def test_guard_module_is_idempotent_and_skips_missing_names():
    handle = _NonReentrantHandle()
    module = _fake_magic_module(handle)
    guard_module(module)
    wrapped = module.detect_from_fobj
    guard_module(module)
    assert module.detect_from_fobj is wrapped
    assert not hasattr(module, "detect_from_content")


def test_install_magic_lock_guards_the_real_magic_module():
    magic = pytest.importorskip("magic")
    install_magic_lock()
    install_magic_lock()
    marker = vol3_magic_guard._GUARD_MARK
    assert getattr(magic.detect_from_fobj, marker, False)
    compat = getattr(magic, "compat", None)
    if compat is not None:
        assert getattr(compat.detect_from_fobj, marker, False)


def test_new_vol3_context_installs_the_lock():
    pytest.importorskip("volatility3")
    magic = pytest.importorskip("magic")
    from memdiver.core.image.context import _new_vol3_context
    _new_vol3_context()
    assert getattr(magic.detect_from_fobj, vol3_magic_guard._GUARD_MARK, False)


def test_real_libmagic_concurrent_detection_is_consistent(tmp_path):
    """Unguarded, this returned garbage (UnicodeDecodeError) or crashed the process."""
    magic = pytest.importorskip("magic")
    install_magic_lock()
    sample = tmp_path / "blob.bin"
    sample.write_bytes(os.urandom(64 * 1024))
    barrier = threading.Barrier(THREADS)

    def detect(_: int) -> str:
        barrier.wait()
        results = set()
        for _ in range(20):
            with open(sample, "rb") as fobj:
                results.add(magic.detect_from_fobj(fobj).mime_type)
        assert len(results) == 1
        return results.pop()

    with ThreadPoolExecutor(THREADS) as pool:
        assert len(set(pool.map(detect, range(THREADS)))) == 1


_CORPUS = os.environ.get("MEMDIVER_SECRETS_CORPUS", "")
_STEM = "ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic"
_IMAGE = Path(_CORPUS) / f"{_STEM}.lime" if _CORPUS else Path("/nonexistent")


@pytest.mark.skipif(not _IMAGE.is_file(),
                    reason="set MEMDIVER_SECRETS_CORPUS to the capture v2b directory")
def test_concurrent_image_context_builds_on_v2b():
    """What the web probe does, 16 at once: crashed the backend in the first round."""
    pytest.importorskip("volatility3")
    from memdiver.core.image.context import ImageContext
    workers = 16
    barrier = threading.Barrier(workers)

    def build(_: int) -> tuple:
        barrier.wait()
        return tuple(ImageContext.build(_IMAGE, None).describe()["physical_layer_chain"])

    for _ in range(3):
        with ThreadPoolExecutor(workers) as pool:
            chains = set(pool.map(build, range(workers)))
        assert len(chains) == 1


def test_vol3_context_factory_installs_the_lock(monkeypatch):
    """The one factory for vol3 contexts guards libmagic, even over a fresh detector."""
    pytest.importorskip("volatility3")
    magic = pytest.importorskip("magic")
    monkeypatch.setattr(magic, "detect_from_fobj", lambda fobj: "unguarded")
    from volatility3.framework import contexts

    from memdiver.core.image.vol3_context import new_vol3_context
    ctx = new_vol3_context()
    assert isinstance(ctx, contexts.Context)
    assert getattr(magic.detect_from_fobj, vol3_magic_guard._GUARD_MARK, False)


@pytest.mark.parametrize("module", ["core/image/context.py", "app/vol3_synth.py",
                                   "engine/vol3_verify.py"])
def test_product_code_builds_vol3_contexts_only_through_the_factory(module):
    from pathlib import Path

    import memdiver
    source = (Path(memdiver.__file__).parent / module).read_text()
    assert "Context()" not in source and "new_vol3_context()" in source
