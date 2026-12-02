from types import SimpleNamespace

import pytest

pytest.importorskip("volatility3")

from memdiver.vol3plugins.memdiver._windows_location import _contiguous_physical


@pytest.mark.parametrize(("pieces", "expected"), [
    ([(0x1FFC, 4, 0x8FFC, 4, "capture"), (0x2000, 4, 0x9000, 4, "capture")], 0x8FFC),
    ([(0x1FFC, 4, 0x8FFC, 4, "capture"), (0x2000, 4, 0xA000, 4, "capture")], None),
    ([(0x1FFC, 4, 0x8FFC, 4, "capture"), (0x2000, 4, 0x9000, 4, "swap")], None),
    ([(0x1FFC, 4, 0x8FFC, 4, "capture")], None),
])
def test_windows_virtual_location_requires_a_contiguous_captured_range(pieces, expected):
    layer = SimpleNamespace(mapping=lambda address, length: iter(pieces))
    assert _contiguous_physical(layer, 0x1FFC, 8, "capture") == expected
