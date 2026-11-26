# constraint_validator

**Mode:** `unknown_key` &nbsp;·&nbsp; **File:** `algorithms/unknown_key/constraint_validator.py`

Test key derivation relationships among candidates from an earlier
analysis, such as `entropy_scan`, `change_point`, or `differential`.

## Parameters (read from `context.extra`)

| Key | Default |
|---|---|
| `candidates: List[Match]` | required |

Set `context.protocol_version` to `TLS12`, `TLS13`, or `SSH2`. MemDiver
selects the corresponding key derivation function from the registry.

## Output

`Match.label` is one of `kdf_validated_*` (constraint held) or `kdf_probe_*` (tested but inconclusive). A match that equals a known value in `context.secrets` has confidence 1.0.
