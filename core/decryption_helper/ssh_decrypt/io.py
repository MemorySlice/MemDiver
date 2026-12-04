"""Private output files of the SSH decrypter."""

from __future__ import annotations

import os


def open_private(path: str):
    """Create (or truncate) ``path`` with mode 0600 before anything is written."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(descriptor, 0o600)
    return os.fdopen(descriptor, "w", encoding="utf-8")
