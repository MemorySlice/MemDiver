"""Drift guard: every ``method_reason_code`` has an en sentence the web UI shows.

The web UI words a run's method reason from ``pipeline:run.method.reasons.<code
minus "method.">``, takes the params a sentence needs from its own
``{{param}}`` placeholders and falls back to the English ``method_reason``, so
a new backend code without a sentence -- or a sentence naming a param the code
never sends -- would never fail on its own. The backend is the source of
truth: the codes are ``app.pipeline_method.REASON_CODES`` and the params each
sends are the fields of its English ``_REASON_TEXT`` sentence (the vitest side,
``tests/frontend/i18n/method-reason-keys.test.ts``, checks every sentence renders).
"""
from __future__ import annotations

import json
import re
import string

from memdiver.app import pipeline_method as pm
from memdiver.app.pipeline_method import REASON_CODES
from tests._paths import REPO_ROOT

EN_PIPELINE = REPO_ROOT / "frontend" / "src" / "i18n" / "locales" / "en" / "pipeline.json"


def _en_sentences() -> dict:
    data = json.loads(EN_PIPELINE.read_text(encoding="utf-8"))
    return data["run"]["method"]["reasons"]


def _placeholders(sentence: str) -> set:
    return set(re.findall(r"\{\{(\w+)\}\}", sentence))


def _sent_params(code: str) -> set:
    """The params *code* sends: its English sentence's fields (+ ``count``, sent unworded)."""
    fields = {f for _, f, _, _ in string.Formatter().parse(pm._REASON_TEXT[code]) if f}
    if code == pm.REASON_TOO_FEW_DUMPS:
        fields |= set(pm.detect_pipeline_method(["only.msl"])["reason_params"])
    return fields


def test_every_backend_code_has_an_en_sentence():
    sentences = _en_sentences()
    for code in REASON_CODES:
        text = sentences.get(code.removeprefix("method."))
        assert isinstance(text, str) and text.strip(), f"no en sentence for {code}"


def test_no_en_sentence_is_dead():
    known = {code.removeprefix("method.") for code in REASON_CODES}
    assert sorted(_en_sentences().keys() - known) == []


def test_every_code_has_an_english_reason():
    assert set(pm._REASON_TEXT) == set(REASON_CODES)


def test_every_en_sentence_names_only_params_its_code_sends():
    sentences = _en_sentences()
    for code in REASON_CODES:
        used = _placeholders(sentences[code.removeprefix("method.")])
        assert used <= _sent_params(code), f"{code}: {sorted(used - _sent_params(code))}"

