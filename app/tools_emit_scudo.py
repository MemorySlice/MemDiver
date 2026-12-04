"""Library producer: the Volatility 3 plugin of a finished Scudo run.

``emit_plugin_scudo`` learns the ``scudo_block`` plugin from a Scudo run's
artifacts (the reference ``hits.json`` and ``candidates.json``), writes it, and
tests it on every dump with that dump's oracle, without re-running the pipeline.
It is the same emitter the pipeline's emit stage runs for ``method="scudo"``
(``app.pipeline.emit_scudo``), so a plugin re-emitted from a big corpus is the
plugin a pipeline run would have written.

Surfaces: the library (``memdiver.services``), the CLI ``memdiver
emit-plugin-scudo``, the MCP tool ``emit_plugin_scudo``; the web UI reaches the
emitter through ``POST /api/pipeline/run`` with ``scudo`` and ``emit``.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Dict, Optional, Sequence

from memdiver.core.service_errors import CapabilityError, ErrorCategory

__all__ = ["emit_plugin_scudo"]

_CODE_ORACLE = "scudo.plugin.oracle_conflict"
_CODE_INPUT = "scudo.plugin.invalid_input"


def _invalid(message: str, code: str = _CODE_INPUT) -> CapabilityError:
    return CapabilityError(message, category=ErrorCategory.INVALID_INPUT, code=code)


def _existing(path: Optional[str], what: str) -> Optional[str]:
    if path is None:
        return None
    resolved = Path(path).expanduser()
    if not resolved.is_file():
        raise CapabilityError(f"{what} not found: {resolved}", category=ErrorCategory.NOT_FOUND)
    return str(resolved)


def emit_plugin_scudo(
    *,
    dump_paths: Sequence[str],
    hits_path: str,
    candidates_path: str,
    output_dir: str,
    name: str = "memdiver_plugin",
    description: Optional[str] = None,
    oracle_path: Optional[str] = None,
    oracle_config: Optional[Dict[str, Any]] = None,
    oracle_config_path: Optional[str] = None,
    pcap_path: Optional[str] = None,
    test_pcaps: Optional[Sequence[Optional[str]]] = None,
    resource_type: str = "tls-pcap",
    pcap_max_records: Optional[int] = None,
    pcap_max_challenges: Optional[int] = None,
    test: bool = True,
    mask: bool = True,
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
    on_progress: Optional[Callable[..., None]] = None,
    is_cancelled: Optional[Callable[[], bool]] = None,
) -> Dict[str, Any]:
    """Write and test the ``scudo_block`` plugin of a finished Scudo run.

    ``dump_paths`` are the run's dumps, the reference first (the dump its
    ``hits.json`` and ``candidates.json`` describe). The plugin finds each key by
    its Scudo block header and offset and proves it from memory alone
    (``derived-state``). The test pass runs it on every dump and checks each
    candidate with that dump's oracle: ``oracle_path`` (a BYO script, used for
    every dump) or ``pcap_path`` (the reference's capture); ``test_pcaps`` gives
    one capture or ``None`` per dump, else each dump's capture with the same stem.
    Without an oracle the dumps stay untested. ``mask=False`` skips the ranking
    mask. Returns the plugin, recipe and test paths, the sites, the run-level
    test counts and the diagnostics; no key byte is in the result.
    """
    from memdiver.app.pipeline.emit_scudo import ScudoEmitInputs, emit_scudo_plugin

    paths = [str(Path(p).expanduser()) for p in dump_paths or ()]
    if not paths:
        raise _invalid("emit_plugin_scudo needs the reference dump at least")
    missing = [p for p in paths if not Path(p).is_file()]
    if missing:
        raise CapabilityError(f"Dump(s) not found: {', '.join(missing)}",
                              category=ErrorCategory.NOT_FOUND)
    if oracle_path and pcap_path:
        raise _invalid("give one oracle source: oracle_path or pcap_path", _CODE_ORACLE)
    if test_pcaps is not None and len(test_pcaps) != len(paths):
        raise _invalid(f"test_pcaps needs one entry per dump ({len(paths)}), "
                       f"got {len(test_pcaps)}")
    from memdiver.architect.vol3_recipe import is_recipe_name

    if not is_recipe_name(name or ""):
        raise _invalid(f"name must be a Python identifier, got {name!r}")
    config = oracle_config
    if oracle_config_path is not None:
        if oracle_config is not None:
            raise _invalid("give oracle_config or oracle_config_path, not both", _CODE_ORACLE)
        from memdiver.engine.oracle import load_oracle_config
        config = load_oracle_config(Path(_existing(oracle_config_path, "oracle config")))
    keys = {"key_file": key_file, "passphrase": passphrase, "kem_key_file": kem_key_file}
    key_material = None
    if any(keys.values()):
        from memdiver.app.key_material import key_material_kwargs
        key_material = key_material_kwargs(**keys)
    inputs = ScudoEmitInputs(
        source_paths=paths, hits_path=_existing(hits_path, "hits.json"),
        candidates_path=_existing(candidates_path, "candidates.json"),
        oracle_path=_existing(oracle_path, "oracle"), oracle_config=config,
        pcap_path=_existing(pcap_path, "pcap"), resource_type=resource_type,
        pcap_max_records=pcap_max_records, pcap_max_challenges=pcap_max_challenges,
        test_pcaps=([str(Path(p).expanduser()) if p else None for p in test_pcaps]
                    if test_pcaps is not None else None),
        key_material=key_material, key_file=key_file, kem_key_file=kem_key_file)
    from memdiver.architect.vol3_recipe import RecipeError

    try:
        record = emit_scudo_plugin(inputs, name=name, output_dir=Path(output_dir).expanduser(),
                                   description=description or "", test=test, mask=mask,
                                   on_progress=on_progress, is_cancelled=is_cancelled)
    except RecipeError as exc:
        raise _invalid(str(exc), "scudo.plugin.no_sites") from exc
    out = {k: v for k, v in record.items() if k != "files"}
    out["artifacts"] = [{"name": kind, "path": path} for kind, path in record["files"]]
    return out
