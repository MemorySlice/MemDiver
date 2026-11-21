"""Drift guard: the cipher names the UI offers vs the backend verifier registry.

Owner: ``memdiver.engine.verification.VERIFIER_REGISTRY``. The Verify Key
panel hand-writes its ``<option>`` list; the other cipher literals (store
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
KNOWN_GAPS = {
    "AES-128-CCM-8": "KeyVerificationPanel.tsx <option> list predates the CCM-8 verifiers (audit B4)",
    "AES-256-CCM-8": "KeyVerificationPanel.tsx <option> list predates the CCM-8 verifiers (audit B4)",
}


def _ui_options() -> set:
    source = read_text(FRONTEND_SRC / "components" / "verification" / "KeyVerificationPanel.tsx")
    select = re.search(r'data-testid="verify-cipher-select"\s*>(.*?)</select>',
                       source, re.DOTALL)
    assert select, "verify-cipher-select <select> not found"
    return set(re.findall(r'<option value="([^"]+)"', select.group(1)))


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
