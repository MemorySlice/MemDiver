"""Drift guard: the cipher names the UI offers vs the backend verifier registry.

Owner: ``memdiver.engine.verification.VERIFIER_REGISTRY``. The Verify Key
panel renders its ``<option>`` list from the exported ``VERIFY_CIPHERS`` tuple
(components/verification/verify-ciphers.ts); the other cipher literals (store
default, CLI default, request-model default, key-finder hand-off) must at least
name a registered verifier.
"""

from __future__ import annotations

import re

from memdiver.api.models import VerifyKeyRequest
from memdiver.engine.verification import VERIFIER_REGISTRY
from tests._drift_guard import FRONTEND_SRC, assert_gaps, iter_cli_actions, read_text

REGISTRY = set(VERIFIER_REGISTRY)

#: Registered backend ciphers the Verify Key dropdown cannot select today.
KNOWN_GAPS: dict = {}


def _ui_options() -> set:
    verification = FRONTEND_SRC / "components" / "verification"
    table = re.search(r"VERIFY_CIPHERS\s*=\s*\[(.*?)\]\s*as const",
                      read_text(verification / "verify-ciphers.ts"), re.DOTALL)
    assert table, "VERIFY_CIPHERS tuple not found"
    panel = read_text(verification / "KeyVerificationPanel.tsx")
    select = re.search(r'data-testid="verify-cipher-select"\s*>(.*?)</select>', panel, re.DOTALL)
    assert select, "verify-cipher-select <select> not found"
    # The dropdown must render the table, not a second hand-written list.
    assert "VERIFY_CIPHERS.map" in select.group(1)
    assert "<option value=\"" not in select.group(1)
    return set(re.findall(r'"([^"]+)"', table.group(1)))


def test_ui_cipher_order_matches_the_registry():
    table = re.search(r"VERIFY_CIPHERS\s*=\s*\[(.*?)\]",
                      read_text(FRONTEND_SRC / "components" / "verification" / "verify-ciphers.ts"), re.DOTALL)
    assert re.findall(r'"([^"]+)"', table.group(1)) == list(VERIFIER_REGISTRY)


def test_ui_offers_no_cipher_the_backend_lacks():
    assert _ui_options() - REGISTRY == set()


def test_ui_offers_every_registered_cipher():
    assert_gaps(REGISTRY - _ui_options(), set(KNOWN_GAPS), "Verify Key cipher options")


def test_cipher_defaults_name_a_registered_verifier():
    store = read_text(FRONTEND_SRC / "stores" / "verification-store.ts")
    defaults = set(re.findall(r'cipher:\s*"([^"]+)"', store))
    assert defaults and defaults <= REGISTRY
    assert VerifyKeyRequest.model_fields["cipher"].default in REGISTRY


def test_cli_cipher_default_is_registered():
    from memdiver.cli.main import build_parser

    defaults = {a.default for _, a in iter_cli_actions(build_parser()) if "--cipher" in a.option_strings}
    assert defaults and defaults <= REGISTRY


def test_keyfinder_handoff_ciphers_are_registered():
    source = read_text(FRONTEND_SRC / "components" / "keyfinders" / "keyfinder-hits.ts")
    block = re.search(r"CIPHER_OF_BITS[^=]*=\s*\{(.*?)\}", source, re.DOTALL)
    assert block
    assert set(re.findall(r'"([A-Z0-9\-]+)"', block.group(1))) <= REGISTRY
