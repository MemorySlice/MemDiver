"""Tests for ``core/log.py``'s console handler.

``setup_logging()`` installs its console handler once per process. It must
write to whatever ``sys.stderr`` is when a record is emitted, not to the
stream that was current at install time: pytest capture (and any host that
redirects stderr) replaces and closes that stream, after which a pinned
handler prints ``--- Logging error --- ValueError: I/O operation on closed
file`` for every record.
"""

from __future__ import annotations

import io
import logging
import sys

import pytest

from memdiver.core.log import setup_logging


@pytest.fixture
def memdiver_logger(monkeypatch):
    """Give the test a handler-less ``memdiver`` logger; restore it afterwards."""
    logger = logging.getLogger("memdiver")
    original_level = logger.level
    monkeypatch.setattr(logger, "handlers", [])
    monkeypatch.setattr(logging, "raiseExceptions", True)
    yield logger
    logger.setLevel(original_level)


def _console_handlers(logger: logging.Logger) -> list[logging.Handler]:
    """Return the logger's stream handlers that are not file handlers."""
    return [
        h
        for h in logger.handlers
        if isinstance(h, logging.StreamHandler) and not isinstance(h, logging.FileHandler)
    ]


def test_console_handler_follows_the_current_stderr(memdiver_logger, monkeypatch):
    first = io.StringIO()
    monkeypatch.setattr(sys, "stderr", first)
    setup_logging()
    logging.getLogger("memdiver.x").warning("record-one")
    assert "record-one" in first.getvalue()

    second = io.StringIO()
    monkeypatch.setattr(sys, "stderr", second)
    first.close()
    logging.getLogger("memdiver.x").warning("record-two")

    output = second.getvalue()
    assert "Logging error" not in output, output
    assert "record-two" in output, output


def test_setup_logging_twice_adds_one_console_handler(memdiver_logger):
    setup_logging()
    setup_logging()
    assert len(_console_handlers(memdiver_logger)) == 1
