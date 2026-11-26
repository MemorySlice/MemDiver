import lzma

import pytest

from memdiver.core.image import staging
from memdiver.core.image.capture_folder import capture_images
from memdiver.core.service_errors import CapabilityError


@pytest.fixture
def archives(tmp_path, monkeypatch):
    monkeypatch.setattr(staging, "memdiver_home", lambda: tmp_path / "home")
    monkeypatch.setattr(staging, "FREE_SPACE_RESERVE", 0)
    sources = []
    for index in range(3):
        path = tmp_path / f"capture-{index}.lime.xz"
        path.write_bytes(lzma.compress(f"LiME{index}".encode()))
        sources.append(path)
    return sources


def test_evicted_archive_stages_again_from_original(archives):
    assert capture_images(archives[0].parent) == (archives, False)
    with staging.staged_image(archives[0]) as first:
        assert first.read_bytes() == b"LiME0"
    for capture in archives[1:]:
        with staging.staged_image(capture) as path:
            assert path.is_file()
    assert not first.exists()
    with staging.staged_image(archives[0]) as restored:
        assert restored == first
        assert restored.read_bytes() == b"LiME0"


def test_pinned_stages_are_not_evicted(archives):
    with staging.staged_image(archives[0]) as first, staging.staged_image(archives[1]) as second:
        with pytest.raises(CapabilityError) as error, staging.staged_image(archives[2]):
            pytest.fail("Staging unnecessarily evicted an active capture")
        assert error.value.code == "image_stage_busy"
        assert first.is_file() and second.is_file()


def test_disk_pressure_can_evict_below_slot_limit(archives, monkeypatch):
    from types import SimpleNamespace

    with staging.staged_image(archives[0]) as first:
        assert first.is_file()
    monkeypatch.setattr(staging.shutil, "disk_usage",
                        lambda _: SimpleNamespace(free=1 if first.exists() else 10))
    with staging.staged_image(archives[1]) as second:
        assert second.read_bytes() == b"LiME1"
        assert not first.exists()


def test_disk_pressure_preserves_a_pinned_entry(archives, monkeypatch):
    from types import SimpleNamespace

    with staging.staged_image(archives[0]) as first:
        monkeypatch.setattr(staging.shutil, "disk_usage", lambda _: SimpleNamespace(free=1))
        with pytest.raises(CapabilityError) as error, staging.staged_image(archives[1]):
            pytest.fail("Staging evicted an active capture")
        assert error.value.code == "image_stage_space"
        assert first.is_file()
        assert not list(first.parent.glob("*.partial"))
