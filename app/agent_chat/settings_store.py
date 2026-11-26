"""Load and save assistant settings through the supplied preference functions."""

from __future__ import annotations

import logging
from typing import Any, Callable, Mapping, Optional, Tuple

from .contracts import AgentSettings

logger = logging.getLogger(__name__)

PREF_KEY = "agent_chat"

ReadPref = Callable[[str, Any], Any]
WritePref = Callable[[str, Any], None]


def load_settings(read_pref: ReadPref) -> Tuple[AgentSettings, bool]:
    """Return the restored settings and a warning flag.

    Use defaults if there is no stored value or if validation fails.
    Set the warning flag when the stored settings are invalid.
    """
    stored = read_pref(PREF_KEY, None)
    if stored is None:
        return AgentSettings(), False
    try:
        if not isinstance(stored, dict):
            raise ValueError("stored agent_chat settings are not an object")
        return AgentSettings().merged(stored), False
    except (ValueError, TypeError) as exc:
        logger.warning("Ignoring invalid agent_chat settings: %s", exc)
        return AgentSettings(), True


def save_settings(write_pref: WritePref, changes: Mapping[str, Any],
                  current: Optional[AgentSettings] = None) -> AgentSettings:
    """Merge ``changes`` into ``current``, validate, persist, return the result.

    Raises ``ValueError`` (nothing written) for unknown or out-of-bounds values.
    """
    updated = (current or AgentSettings()).merged(changes)
    write_pref(PREF_KEY, updated.to_dict())
    return updated
