"""The VerificationResource protocol."""

from __future__ import annotations

from typing import Iterable, Protocol, runtime_checkable

from memdiver.engine.resources.challenge import DecryptionChallenge


@runtime_checkable
class VerificationResource(Protocol):
    """Provide verification challenges derived from a supplied artifact.

    Declare the protocol so the oracle can select the applicable
    derivation and verification rules.
    """

    @property
    def protocol(self) -> str: ...

    def challenges(self) -> Iterable[DecryptionChallenge]: ...
