"""Verify a candidate against challenges from a supplied artifact.

A resource supplies typed challenges. The oracle uses the appropriate
key derivation and cipher verification for each challenge.
"""

from memdiver.engine.resources.challenge import (
    DecryptionChallenge,
    DerivationContext,
    SuccessStrategy,
)
from memdiver.engine.resources.base import VerificationResource
from memdiver.engine.resources.oracle import ResourceOracle

__all__ = [
    "DecryptionChallenge",
    "DerivationContext",
    "SuccessStrategy",
    "VerificationResource",
    "ResourceOracle",
]
