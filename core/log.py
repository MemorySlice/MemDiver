"""Centralized logging configuration for MemDiver."""

import json
import logging
import sys
from pathlib import Path
from typing import Optional


def setup_logging(
    level: str = "INFO",
    log_file: Optional[str] = None,
    config_path: Optional[Path] = None,
) -> logging.Logger:
    """Configure and return the shared MemDiver logger.

    An existing config file can override the level or file path from its
    logging section. Set the level on each call. Install the console and
    optional file handlers when the logger has no handlers.
    """
    if config_path and config_path.exists():
        with open(config_path) as f:
            cfg = json.load(f)
        log_cfg = cfg.get("logging", {})
        level = log_cfg.get("level", level)
        log_file = log_cfg.get("file", log_file)

    root_logger = logging.getLogger("memdiver")
    root_logger.setLevel(getattr(logging, level.upper(), logging.INFO))

    if not root_logger.handlers:
        fmt = logging.Formatter(
            "%(asctime)s %(name)s %(levelname)s %(message)s",
            datefmt="%H:%M:%S",
        )
        console = logging.StreamHandler(sys.stderr)
        console.setFormatter(fmt)
        root_logger.addHandler(console)

        if log_file:
            fh = logging.FileHandler(log_file)
            fh.setFormatter(fmt)
            root_logger.addHandler(fh)

    return root_logger
