"""Open dump sources and Memory Slice readers with optional decryption material.

Reuse the shared cache for unkeyed reads. Keyed sources can be reused
within one request or job through :class:`KeyedSources`.
"""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, NamedTuple, Optional


def key_material_kwargs(
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
) -> dict:
    """Read key arguments and return keyword arguments for the dump opener."""
    from memdiver.core.key_material import from_files
    return from_files(key_file, passphrase, kem_key_file)


#: The decryption inputs every surface names alike (file-path idiom: library,
#: CLI ``--key-file`` / ``--passphrase`` / ``--kem-key-file``, MCP, REST).
KEY_INPUT_FIELDS = ("key_file", "passphrase", "kem_key_file")


def given_key_inputs(key_inputs: Optional[dict]) -> dict:
    """The non-empty entries of *key_inputs* (a :data:`KEY_INPUT_FIELDS` mapping)."""
    return {name: key_inputs[name] for name in KEY_INPUT_FIELDS
            if (key_inputs or {}).get(name)}


def has_key_material(km: dict) -> bool:
    """Return true if any decryption material is present in a kwargs dict."""
    return any(v is not None for v in km.values())


@contextmanager
def open_dump_source(path: str, km: dict,
                     region_filter: object = None) -> Iterator[object]:
    """Yield an open dump source with optional key material and region filtering.

    Open a fresh source when key material is supplied and close it on exit.
    Otherwise lease a cached source. Apply a region filter to the current
    view if the source supports it.
    """
    from memdiver.app.reader_cache import cached_dump_source

    if has_key_material(km):
        source = _open_keyed(path, km, region_filter)
        try:
            yield source
        finally:
            source.close()
    else:
        with cached_dump_source(Path(path)) as source:
            _apply_view_filter(source, region_filter)
            yield source


def _open_keyed(path: object, km: dict, region_filter: object = None) -> object:
    """Open a fresh source with key material. The caller closes it."""
    from memdiver.core.dump_source import open_dump

    source = open_dump(Path(path), region_filter=region_filter, **km)
    try:
        source.open()
    except BaseException:
        source.close()  # a half-open reader (file/mmap mapped, header refused)
        raise
    return source


def _apply_view_filter(source: object, region_filter: object) -> None:
    """Set *region_filter* on *source* when given and supported."""
    if region_filter is None:
        return
    setter = getattr(source, "set_region_filter", None)
    if callable(setter):
        setter(region_filter)


@contextmanager
def open_msl_reader(path: str, km: dict) -> Iterator[object]:
    """Yield an opened MslReader, honouring decryption key material.

    Keyed opens construct a fresh ``MslReader`` with the key material;
    unkeyed opens reuse the shared cache.
    """
    from memdiver.app.reader_cache import cached_msl_reader

    if has_key_material(km):
        from memdiver.msl.reader import MslReader

        with MslReader(Path(path), **km) as reader:
            yield reader
    else:
        with cached_msl_reader(Path(path)) as reader:
            yield reader


class KeyedSources:
    """Reuse keyed dump sources within one request or job.

    Open each keyed path on first use and retain it until the pool
    closes. Consumers share the source and must leave its view state
    intact. An opener with different options creates a separate source.
    """

    def __init__(self, km: dict) -> None:
        self._km = dict(km)
        self._keyed = has_key_material(self._km)
        self._open: dict = {}

    def __enter__(self) -> "KeyedSources":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        """Close every pooled source (each one, even when an earlier close raises)."""
        from contextlib import ExitStack

        opened, self._open = list(self._open.values()), {}
        with ExitStack() as closing:
            for source in opened:
                closing.callback(source.close)

    @contextmanager
    def source(self, path: object) -> Iterator[object]:
        """Yield a pooled keyed source or lease an unkeyed source."""
        if not self._keyed:
            with open_dump_source(str(path), self._km) as source:
                yield source
            return
        yield self._pooled(path)

    def opener(self, path: object, **open_kwargs: object) -> object:
        """Return a source context for the supplied path and opener options.

        Reuse a keyed source only if the options equal the pool's key
        material. Its context leaves it open for later use.
        """
        from contextlib import nullcontext

        from memdiver.core.dump_source import open_dump

        if not self._keyed or open_kwargs != self._km:
            return open_dump(Path(path), **open_kwargs)
        return nullcontext(self._pooled(path))

    def _pooled(self, path: object) -> object:
        slot = Path(str(path)).expanduser().resolve()
        source = self._open.get(slot)
        if source is None:
            source = self._open[slot] = _open_keyed(path, self._km)
        return source


class ProbedKey(NamedTuple):
    """Hold the tag status from a key probe."""

    tag_status: object
    backend_hint: Optional[str] = None


def probe_dump_key(path: object, km: dict) -> ProbedKey:
    """Probe a Memory Slice key without opening the full dump source.

    The probe checks only the first cipher block. A successful probe
    leaves later ciphertext unchecked. For other dump formats, return
    the unencrypted status.
    """
    from memdiver.core.dump_source import MslDumpSource, open_dump
    from memdiver.msl.enums import TagStatus
    from memdiver.msl.reader import MslReader

    if not isinstance(open_dump(Path(str(path)), **km), MslDumpSource):
        return ProbedKey(TagStatus.NOT_ENCRYPTED)
    reader = MslReader(Path(str(path)), **km)
    return ProbedKey(reader.probe_key(), reader.backend_hint)
