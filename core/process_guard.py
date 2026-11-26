"""Stop helper processes when their original parent exits.

Use the process initializer to start a watchdog in the child.
On platforms with process reparenting, a changed parent ID triggers
cleanup and exit. The guarded synchronization manager installs
the same initializer before starting its server.
"""

from __future__ import annotations

import logging
import multiprocessing.util
import os
import sys
import threading
import time
from multiprocessing.managers import SyncManager
from typing import Callable, Optional

logger = logging.getLogger("memdiver.core.process_guard")

# Deliberately coarse. Nothing waits on this interval: unlike
# ``task_manager.DRAIN_POLL_S`` (which bounds a blocking ``queue.get`` a caller
# is sitting inside), this only bounds how long an ALREADY-orphaned child
# lingers before it notices, and by definition its parent is dead and nobody is
# blocked on the answer. The probe itself is free (``os.getppid()`` measured at
# 173 ns), but each armed watchdog is a periodic timer in an otherwise idle
# process - at 1 Hz, three of them (two pool workers plus the Manager) keep
# macOS App Nap off forever and show up as wakeups in ``powermetrics``. 5 s is a
# 5x cut in idle wakeups with no observable downside.
DEFAULT_POLL_INTERVAL_S: float = 5.0


def _terminate_orphan() -> None:
    """Run multiprocessing exit finalizers, then exit the process.

    The finalizers can remove the manager's temporary socket directory.
    Exit from the watchdog thread with ``os._exit`` to stop the process.
    """
    try:
        # Private, and absent from typeshed's stub, but it is the only
        # entry point that runs the atexit finalizer chain on demand.
        multiprocessing.util._exit_function()  # type: ignore[attr-defined]
    except Exception:  # pragma: no cover - best effort; exiting matters more
        logger.debug("orphan finalizers failed; exiting anyway", exc_info=True)
    os._exit(0)


def _watch_for_reparenting(
    original_ppid: int,
    poll_interval: float,
    getppid: Callable[[], int],
    on_orphan: Callable[[], None],
) -> None:
    """Poll the parent pid and invoke ``on_orphan`` once it changes."""
    while True:
        time.sleep(poll_interval)
        try:
            current_ppid = getppid()
        except Exception:  # pragma: no cover - defensive; a broken probe must
            # not take the child down, so stop watching instead of guessing.
            logger.debug("parent probe failed; watchdog stopping", exc_info=True)
            return
        # Compare against the ORIGINAL parent, never against pid 1. Under an
        # ancestor that has claimed PR_SET_CHILD_SUBREAPER (systemd user
        # sessions, container init shims, some IDE runners) an orphan is
        # reparented to that subreaper, not to init, so `== 1` would be a
        # watchdog that silently never fires on exactly the machines that need
        # it most. Any change of parent means the original one is gone.
        if current_ppid != original_ppid:
            on_orphan()
            return


def install_parent_death_watchdog(
    *,
    poll_interval: float = DEFAULT_POLL_INTERVAL_S,
    _getppid: Callable[[], int] = os.getppid,
    _on_orphan: Callable[[], None] = _terminate_orphan,
) -> Optional[threading.Thread]:
    """Start a daemon thread to watch the original parent process ID.

    Return the thread, or ``None`` on Windows or if setup fails.
    """
    if sys.platform == "win32":
        # Windows has no reparenting and no AF_UNIX listener directory, so
        # there is neither a signal to watch for nor a leak to clean up.
        return None
    try:
        original_ppid = _getppid()
        watcher = threading.Thread(
            target=_watch_for_reparenting,
            args=(original_ppid, poll_interval, _getppid, _on_orphan),
            name="memdiver-parent-death-watchdog",
            # Daemon, or this thread would hold a NORMAL interpreter shutdown
            # open for up to one poll interval on every well-behaved exit.
            daemon=True,
        )
        watcher.start()
        return watcher
    except Exception:
        logger.debug("parent-death watchdog not installed", exc_info=True)
        return None


def guard_child_process() -> None:
    """Install the parent-death watchdog in a spawned child."""
    install_parent_death_watchdog()


def start_guarded_sync_manager(ctx) -> SyncManager:
    """Start a synchronization manager with the watchdog initializer.

    Use the caller's multiprocessing context.
    """
    manager = SyncManager(ctx=ctx)
    manager.start(initializer=guard_child_process)
    return manager
