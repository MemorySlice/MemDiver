"""Prepare labeled findings and compare proofs for multi-key synthesis.

Each label supplies a known key or a located hit. Oracle selection
uses the label's explicit list or shorthand first. Otherwise use
the matching preset or the call default. A target is proven when
every required label has a proven hit.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from memdiver.core.needle import normalize_hex
from memdiver.core.service_errors import CapabilityError, ErrorCategory
from memdiver.engine.vol3_verify import PROVEN_PREFIX

KEYS_KIND_SSH = "ssh"
_PACKET_RESIDUE_SSH = {"kind": "packet-residue", "params": {"protocol": "ssh"}}
#: Per keys_kind, the default ordered oracle list of each key role (label prefix).
KEYS_KIND_PRESETS: Dict[str, Dict[str, Tuple[Dict[str, Any], ...]]] = {
    KEYS_KIND_SSH: {
        "enc": ({"kind": "derived-state", "params": {"chain": "aes"}}, _PACKET_RESIDUE_SSH),
        "mac": ({"kind": "derived-state", "params": {"chain": "hmac-sha256"}},
                _PACKET_RESIDUE_SSH),
    },
}
KEYS_KINDS = tuple(KEYS_KIND_PRESETS)
#: Per ``(keys_kind, role, length)``, the preset that replaces :data:`KEYS_KIND_PRESETS`' for
#: a key of one length: a 64-byte ssh ``enc`` key is chacha20-poly1305@openssh.com (K_2 || K_1).
KEYS_KIND_LENGTH_PRESETS: Dict[Tuple[str, str, int], Tuple[Dict[str, Any], ...]] = {
    (KEYS_KIND_SSH, "enc", 64): (
        {"kind": "derived-state", "params": {"chain": "chacha20-keystream"}},
        _PACKET_RESIDUE_SSH),
}
#: How a plugin row's Detail names the pointer-path label(s) that reached its key.
PATH_MARK = "; path "
_ENTRY_FIELDS = frozenset({"label", "key_hex", "hit", "oracles", "oracle_kind",
                           "oracle_params", "full_image_key_hex"})
_ORACLE_FIELDS = frozenset({"kind", "params", "sample_path"})


def _invalid(message: str, code: str) -> CapabilityError:
    return CapabilityError(message, category=ErrorCategory.INVALID_INPUT,
                           code=f"synth.vol3_plugin.{code}")


@dataclass(frozen=True)
class KeySpec:
    """One checked ``keys`` entry; ``oracles`` are ``OracleRequest`` objects."""

    label: str
    key_hex: Any
    hit: Optional[Mapping[str, Any]]
    oracles: Tuple[Any, ...]
    image_key_hex: str = ""


def parse_keys(keys: Any, *, keys_kind: Optional[str], oracle_kind: str,
               oracle_params: Optional[Mapping[str, Any]],
               oracle_sample_path: Any = None) -> List[KeySpec]:
    """Validate key entries, require unique labels, and resolve their oracle chains."""
    if keys_kind and keys_kind not in KEYS_KIND_PRESETS:
        raise _invalid(f"unknown keys_kind {keys_kind!r}; known: {list(KEYS_KINDS)}",
                       "unknown_keys_kind")
    if not isinstance(keys, (list, tuple)) or not keys:
        raise _invalid("keys must be a non-empty list of {label, key_hex | hit, ...}",
                       "keys_form")
    default = _default_oracle(oracle_kind, oracle_params, oracle_sample_path)
    specs = [_parse_entry(entry, index, keys_kind, default) for index, entry in enumerate(keys)]
    labels = [spec.label for spec in specs]
    repeated = sorted({label for label in labels if labels.count(label) > 1})
    if repeated:
        raise _invalid(f"key labels must be unique; repeated: {repeated}", "keys_form")
    return specs


def refuse_single_key_args(*, key_hex: Any, hit: Any, key_label: Optional[str],
                           full_image_key_hex: str, locator: Optional[str]) -> None:
    """Reject single-key options and the anchor-regex locator in multi-key mode."""
    mixed = [name for name, value in (("key_hex", key_hex), ("hit", hit),
                                      ("key_label", key_label),
                                      ("full_image_key_hex", full_image_key_hex)) if value]
    if mixed:
        raise _invalid(f"keys= replaces {mixed}: put them in each keys entry", "key_form")
    if locator == "anchor_regex":
        raise _invalid("keys= learns one pointer path per label: locator must be "
                       "pointer_path or auto", "keys_locator")


def _default_oracle(kind: str, params: Optional[Mapping[str, Any]],
                    sample: Any) -> Optional[Dict[str, Any]]:
    if not kind:
        return None
    if sample is not None and not isinstance(sample, str):
        raise _invalid("with keys=, oracle_sample_path is one path (per label: "
                       "keys[i].oracles[j].sample_path)", "keys_form")
    return {"kind": kind, "params": dict(params or {}), "sample_path": sample}


def _parse_entry(entry: Any, index: int, keys_kind: Optional[str],
                 default: Optional[Dict[str, Any]]) -> KeySpec:
    if not isinstance(entry, Mapping):
        raise _invalid(f"keys[{index}] is not an object", "keys_form")
    unknown = sorted(set(entry) - _ENTRY_FIELDS)
    if unknown:
        raise _invalid(f"keys[{index}] has unknown fields {unknown}", "keys_form")
    label = _checked_label(entry.get("label"), index)
    if bool(entry.get("key_hex")) == (entry.get("hit") is not None):
        raise _invalid(f"keys[{index}] ({label}) needs exactly ONE of key_hex / hit",
                       "key_form")
    oracles = tuple(_oracle_request(o, label) for o in
                    _entry_oracles(entry, label, keys_kind, default))
    return KeySpec(label, entry.get("key_hex") or "", entry.get("hit"), oracles,
                   str(entry.get("full_image_key_hex") or ""))


def _checked_label(label: Any, index: int) -> str:
    from memdiver.architect.vol3_recipe import RecipeError, check_label

    try:
        return check_label(label)
    except RecipeError as exc:
        raise _invalid(f"keys[{index}]: {exc}", "keys_form") from None


def _entry_oracles(entry: Mapping[str, Any], label: str, keys_kind: Optional[str],
                   default: Optional[Dict[str, Any]]) -> Sequence[Mapping[str, Any]]:
    """Resolve the oracle list in order of specificity.

    Prefer the entry list or shorthand, then a length-specific or
    role-specific preset, then the call default.
    """
    if entry.get("oracles"):
        if not isinstance(entry["oracles"], (list, tuple)):
            raise _invalid(f"keys entry {label}: oracles must be a list", "keys_form")
        return list(entry["oracles"])
    if entry.get("oracle_kind"):
        return [{"kind": entry["oracle_kind"], "params": entry.get("oracle_params") or {}}]
    role = label.split("_", 1)[0]
    preset = (length_preset(keys_kind, role, _entry_key_length(entry))
              or KEYS_KIND_PRESETS.get(keys_kind or "", {}).get(role))
    if preset:
        return list(preset)
    if default:
        return [default]
    raise _invalid(f"keys entry {label} has no oracle: give it oracles / oracle_kind, a "
                   f"keys_kind whose roles include its prefix, or a call oracle_kind",
                   "oracle_required")


def length_preset(keys_kind: Optional[str], role: str,
                  length: Optional[int]) -> Optional[Tuple[Dict[str, Any], ...]]:
    """The *role*'s preset for a key of *length* bytes, or None (the role's usual preset)."""
    return KEYS_KIND_LENGTH_PRESETS.get((keys_kind or "", role, length or 0))


def _entry_key_length(entry: Mapping[str, Any]) -> Optional[int]:
    """The entry's key length in bytes (its first key_hex, else its hit), or None if unclear."""
    if entry.get("hit") is not None:
        length = entry["hit"].get("length") if isinstance(entry["hit"], Mapping) else None
        return length if isinstance(length, int) else None
    key_hex = entry.get("key_hex")
    if isinstance(key_hex, (list, tuple)):
        key_hex = key_hex[0] if key_hex else ""
    try:
        return len(bytes.fromhex(normalize_hex(str(key_hex or "")))) or None
    except ValueError:
        return None


def _oracle_request(item: Any, label: str) -> Any:
    from memdiver.architect.vol3_recipe_multikey import OracleRequest
    from memdiver.oracles import UnknownFormatError, get_format

    if not isinstance(item, Mapping) or not item.get("kind"):
        raise _invalid(f"keys entry {label}: each oracle needs a kind", "keys_form")
    unknown = sorted(set(item) - _ORACLE_FIELDS)
    if unknown:
        raise _invalid(f"keys entry {label}: oracle fields {unknown} are unknown", "keys_form")
    try:
        get_format(str(item["kind"]))
    except UnknownFormatError as exc:
        raise _invalid(str(exc).strip("'\""), "unknown_oracle") from exc
    return OracleRequest(str(item["kind"]), dict(item.get("params") or {}),
                         item.get("sample_path") or None)


# ---------------------------------------------------------------------------
# Judging a verify target per label
# ---------------------------------------------------------------------------

def detail_labels(detail: Any) -> List[str]:
    """The pointer-path labels a row's Detail names (``...; path a,b; ...``)."""
    text = str(detail or "")
    if PATH_MARK not in text:
        return []
    return text.split(PATH_MARK, 1)[1].split(";", 1)[0].split(",")


class LabelJudge:
    """Evaluate candidate proofs for individual labels.

    Each label accepts proof from its configured oracle chain.
    If an expected key is supplied, the candidate must match it.
    """

    def __init__(self, chains: Mapping[str, Sequence[str]]) -> None:
        self.chains = {label: [f"{PROVEN_PREFIX}{kind}" for kind in kinds]
                       for label, kinds in chains.items()}

    @property
    def labels(self) -> List[str]:
        return list(self.chains)

    def _proves(self, label: str, proven: Any, key_hex: Any,
                expected: Optional[Mapping[str, Optional[bytes]]]) -> bool:
        key = (expected or {}).get(label)
        return (proven in self.chains[label]
                and (key is None or str(key_hex or "").lower() == key.hex()))

    def rows_proven(self, rows: Sequence[Mapping[str, Any]],
                    expected: Optional[Mapping[str, Optional[bytes]]]) -> List[Dict[str, Any]]:
        """Return proof rows whose detail names a label and whose oracle matches it."""
        return [{"key_offset": int(row["KeyOffset"]), "pattern_offset": int(row["PatternOffset"]),
                 "proven": row.get("Proven"), "label": label}
                for row in rows for label in detail_labels(row.get("Detail"))
                if label in self.chains
                and self._proves(label, row.get("Proven"), row.get("KeyHex"), expected)]

    def hits_proven(self, hits: Sequence[Any],
                    expected: Optional[Mapping[str, Optional[bytes]]]) -> List[Dict[str, Any]]:
        """Return proof hits that match a label's expected key and oracle."""
        return [{"key_offset": hit.key_absolute_offset, "pattern_offset": hit.offset,
                 "proven": hit.proven, "label": label}
                for hit in hits for label in self.chains
                if (expected or {}).get(label) is not None
                and self._proves(label, hit.proven, hit.key_hex, expected)]

    @staticmethod
    def image_attempts(image_keys: Optional[Mapping[str, Optional[bytes]]]
                       ) -> List[Tuple[Optional[int], Any, List[str]]]:
        """Create one full-image attempt with optional expected keys."""
        return [(None, dict(image_keys) if image_keys else None, [])]

    def label_verdicts(self, proven_hits: Sequence[Mapping[str, Any]]
                       ) -> Dict[str, Dict[str, Any]]:
        """Count proven hits and list their distinct oracle labels per role."""
        per_label = {}
        for label in self.chains:
            mine = [h for h in proven_hits if h.get("label") == label]
            per_label[label] = {"proven": bool(mine), "hits": len(mine),
                                "oracles": sorted({str(h.get("proven")) for h in mine})}
        return per_label
