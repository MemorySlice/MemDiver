"""The errors of the WireGuard decrypter: an unusable capture or key export."""

from __future__ import annotations

from memdiver.core.service_errors import CapabilityError, ErrorCategory

# ``KeyExportError.code`` values: why a key export was rejected.
NOT_JSON = "not_json"
WIRESHARK_KEY_LOG = "wireshark_key_log"
NOT_A_KEY_EXPORT = "not_a_key_export"


class InputError(CapabilityError):
    """A capture or key export the decrypter cannot use; the message says why."""

    def __init__(self, message: str, *, code: str = "wireguard_input") -> None:
        super().__init__(message, category=ErrorCategory.INVALID_INPUT, code=code)


class KeyExportError(InputError):
    """A key export the decrypter cannot use. ``code`` says why, ``path`` names the file.

    Each surface words the remedy (for example the command that writes the
    right export) from ``code``; the message itself stays surface-neutral.
    """

    def __init__(self, message: str, *, code: str, path) -> None:
        super().__init__(message, code=code)
        self.path = path
