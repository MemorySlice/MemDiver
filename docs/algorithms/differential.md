# differential

**Mode:** `unknown_key` &nbsp;·&nbsp; **File:** `algorithms/unknown_key/differential.py`

Compare at least two dumps from the same phase. MemDiver measures variance
at corresponding byte offsets. It reports high-variance regions with sizes
near 32 or 48 bytes. Changes in layout can also produce high variance.
Use the result to select candidates for verification.

The figure shows the method on one region from three dumps. Each column
gets a variance and a class. A run of high-variance bytes of key size
becomes a candidate.

:::{figure} ../_static/figures/algorithms/differential_matrix.svg
:alt: A note at the top says that the figure shows one region from three dumps of the same program, with the byte columns aligned. For .msl dumps, consensus first pairs the regions by their region_align key, here anon:HEAP:0x21000:0, not by address. Below it, a byte matrix has one row per dump (dump 0, dump 1, dump 2) and one column per byte offset, from +0 to +17 and then +44. Braces above the columns name the fields: a 3-byte header, a 2-byte counter, an 8-byte pointer and a 32-byte secret that is new in every run. Under the matrix, a bar chart shows the variance of each column on a log scale, with dashed lines at the thresholds 200 and 3000. The header columns and the top three pointer bytes have variance 0. The counter columns have small bars below 200. The five low pointer bytes have bars between 200 and 3000. The secret columns have bars above 3000. A class row under the chart labels each column inv, str, ptr or key. A brace under the key cells says that a contiguous high-variance run of 32 bytes becomes a candidate region. A note says that the top pointer bytes 7f 00 00 never change, so they stay invariant. On the right, a legend lists the ByteClass thresholds: KEY_CANDIDATE above 3000, POINTER at most 3000, STRUCTURAL at most 200 and INVARIANT at 0. A note under the legend says that differential reports runs of 32 or 48 bytes, plus or minus 8 bytes, after it bridges gaps of up to 4 bytes.
:width: 100%
:align: center

Differential analysis: stack aligned dumps, compute the variance of each byte column, classify it, and report key-sized high-variance runs.
:::

## Parameters (read from `context.extra`)

| Key | Default |
|---|---|
| `dump_paths: List[Path]` | required, ≥2 |

The length tolerance is 8 bytes on either side of each target size. The
algorithm can join high-variance runs across gaps of up to 4 bytes.

## Output

`Match.label = "diff_key_candidate_{N}B"`. Requires at least 2 dump paths or the algorithm returns confidence 0.

## Sources and further reading

- Daniel Baier and Martin Lambertz (2026) describe the Memory Slice format
  and the differential method for separate captures of the same process.
  [Memory Slice: A Process-Centric Dump Format for Differential Memory Analysis and Volatility 3 Plugin Synthesis](https://doi.org/10.1145/3848418)
