# differential

**Mode:** `unknown_key` &nbsp;·&nbsp; **File:** `algorithms/unknown_key/differential.py`

Compare at least two dumps from the same phase. MemDiver measures variance
at corresponding byte offsets. It reports high-variance regions with sizes
near 32 or 48 bytes. Changes in layout can also produce high variance.
Use the result to select candidates for verification.

## Parameters (read from `context.extra`)

| Key | Default |
|---|---|
| `dump_paths: List[Path]` | required, ≥2 |

The length tolerance is 8 bytes on either side of each target size. The
algorithm can join high-variance runs across gaps of up to 4 bytes.

## Output

`Match.label = "diff_key_candidate_{N}B"`. Requires at least 2 dump paths or the algorithm returns confidence 0.
