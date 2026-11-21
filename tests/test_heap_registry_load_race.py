"""The lazy built-in registration is complete before any thread reads the registry."""

from __future__ import annotations

import threading
import time

from memdiver.heap import builtin, registry


def test_concurrent_first_use_sees_the_full_registry(monkeypatch):
    original = builtin.register_builtin_allocators
    started = threading.Event()

    def slow_register():
        started.set()
        time.sleep(0.2)
        original()

    monkeypatch.setattr(registry, "_ALLOCATOR_REGISTRY", {})
    monkeypatch.setattr(registry, "_LOADED", False)
    monkeypatch.setattr(builtin, "register_builtin_allocators", slow_register)
    seen = {}

    def loader():
        seen["loader"] = len(registry.registered_allocators())

    def reader():
        started.wait(2)
        seen["reader"] = len(registry.registered_allocators())

    threads = [threading.Thread(target=loader), threading.Thread(target=reader)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(5)
    assert seen["reader"] == seen["loader"] > 0


def test_reentrant_use_from_the_loading_thread_returns_early(monkeypatch):
    monkeypatch.setattr(registry, "_ALLOCATOR_REGISTRY", {})
    monkeypatch.setattr(registry, "_LOADED", False)
    calls = []
    original = builtin.register_builtin_allocators

    def reentrant_register():
        calls.append(len(registry.registered_allocators()))  # re-enters the lock
        original()

    monkeypatch.setattr(builtin, "register_builtin_allocators", reentrant_register)
    assert registry.registered_allocators()
    assert calls == [0]
