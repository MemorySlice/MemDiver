"""Format confirmed TLS secrets for export as an NSS key log."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from ._pipeline_common import _crypto_secret_from_dict


# ----------------------------------------------------------------------
# export-keylog  (Wireshark-loadable NSS key log from recovered secrets)
# ----------------------------------------------------------------------


def keylog_result(
    *,
    secrets: List[dict],
    output_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Format supplied TLS secrets as NSS key log lines.

    Each item supplies a canonical ``secret_type`` label and hexadecimal
    ``client_random`` and ``secret`` values. Return the text, line count,
    and output path. When *output_path* is set, write the full text
    there. Invalid required fields, labels, or hex raise a capability
    error.
    """
    from memdiver.core.keylog import format_keylog_lines
    from memdiver.core.models import CryptoSecret

    crypto_secrets: List[CryptoSecret] = [
        _crypto_secret_from_dict(item, index=i) for i, item in enumerate(secrets)
    ]

    keylog = format_keylog_lines(crypto_secrets)
    if output_path is not None:
        Path(output_path).write_text(keylog)
    return {
        "keylog": keylog,
        "count": keylog.count("\n"),
        "output_path": output_path,
    }
