"""invalid_input / raise_if_cancelled shared helpers."""
import pytest

from memdiver.core.service_errors import CapabilityError, ErrorCategory, invalid_input
from memdiver.engine.progress import Cancelled, raise_if_cancelled


def test_invalid_input_builds_error_without_raising():
    err = invalid_input("bad", "bad_code")
    assert isinstance(err, CapabilityError)
    assert err.category is ErrorCategory.INVALID_INPUT
    assert err.code == "bad_code" and str(err) == "bad"
    assert err.status == 400


def test_invalid_input_code_optional():
    assert invalid_input("x").code is None


def test_raise_if_cancelled():
    raise_if_cancelled(None)
    raise_if_cancelled(lambda: False)
    with pytest.raises(Cancelled):
        raise_if_cancelled(lambda: True)
