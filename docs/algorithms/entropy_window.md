# entropy_window

**Mode:** `unknown_key` &nbsp;·&nbsp; **File:** `algorithms/keyfinders/entropy_window.py`

`entropy_window` reports key-sized windows of near-random bytes. It scans
16, 24, 32, 48 and 64-byte windows by default, and each size gets its own
entropy threshold. It is the least specific key finder. A hit is a candidate
for an oracle, not a key, and the finder sets no proof. It runs the generic
[`entropy_scan`](entropy_scan.md) once per size. The section "Compared with entropy_scan" lists the differences.
How to use it: [Key finders](../user_guide/keyfinders.md).

## Idea

Key bytes look random, so a window that holds a key has a high Shannon entropy.
A short window cannot score 8 bits per byte: `n` bytes hold at most `n`
different values, so the maximum is `log2(n)`. The finder therefore scales the
threshold to the window size. Many other bytes also look random, so the result
is a shortlist that an oracle must check.

:::{figure} ../_static/figures/keyfinders/entropy_window_scan.svg
:alt: Panel a, top left, shows a sketch of one memory window as a byte strip: struct fields, ASCII text, zeros, a 32-byte key, zeros, compressed data and small integers. Under the strip, a line chart shows the entropy in bits per byte of the 32-byte window that starts at each offset from 0 to 420. A dotted line at 5.0 marks log2 32, the most a 32-byte window can reach. A dashed line at 4.5 marks the threshold for 32 bytes. The curve stays below the threshold over the fields and the text, drops to zero over the zeros, peaks above the threshold at the key, and stays above it over the compressed data. Each part above the threshold gives one reported window: the key, and a window in the compressed data, which is also a hit. Panel b, top right, is a table of the threshold per window size, with the maximum log2 n, the mean entropy of n random bytes and the threshold: 16 bytes 4.00, 3.94, 3.63; 24 bytes 4.58, 4.50, 4.15; 32 bytes 5.00, 4.88, 4.50; 48 bytes 5.58, 5.41, 4.99; 64 bytes 6.00, 5.77, 5.31. A note says that the threshold is 0.92 times the random mean, so it is 4.5 at 32 bytes, and that a fixed 4.5 would be out of reach for 16 bytes. The bottom row is a flow: the bytes, one scan per size (16, 24, 32, 48, 64, step 1), keep the windows whose entropy is at or above the threshold for that size, merge overlapping windows within one size and keep the highest entropy, and report high_entropy_window matches, which are candidates and not keys. An arrow labelled shortlist goes to an oracle (verify, brute-force, or a capture). A note says that only the oracle tells a key from other random-looking bytes, and that the finder sets no proof block.
:width: 100%
:align: center

`entropy_window`: one entropy scan per key size, each with a threshold scaled to that size, gives a shortlist for an oracle.
:::

The figure shows one 32-byte scan over a sketched memory window, the threshold
for each size, and the path from the bytes to the oracle.

## Pseudo-code

This is simplified pseudo-code. The real scan uses vectorised histograms and an
entropy estimate first, with the same result.

```python
KEY_WINDOW_SIZES = (16, 24, 32, 48, 64)

def find_high_entropy_windows(data, window_sizes=KEY_WINDOW_SIZES, threshold=None, step=1):
    if not window_sizes or min(window_sizes) < 1 or step < 1:
        raise ValueError("window sizes and step must be >= 1")
    matches = []
    for w in window_sizes:                      # one entropy_scan run per size
        t = default_entropy_threshold(w) if threshold is None else threshold
        hits = [(s, H(data[s:s + w])) for s in range(0, len(data) - w + 1, step)
                if H(data[s:s + w]) >= t]       # Shannon entropy, bits/byte
        for group in overlapping(hits):         # windows of this size that overlap
            s, h = first_with_highest_entropy(group)
            matches.append(Match(offset=s, length=w, label="high_entropy_window",
                                 metadata={"entropy": h, "window_size": w, "threshold": t}))
    return sorted(matches, key=lambda m: (m.offset, m.length))

def default_entropy_threshold(w):
    # 4.5 at 32 bytes, and the same fraction (~0.92) of the mean entropy
    # of w random bytes at every other size
    return 4.5 if w == 32 else 4.5 / random_window_entropy(32) * random_window_entropy(w)
```

Real code: {gh}`algorithms/keyfinders/entropy_window.py` (`find_high_entropy_windows`),
{gh}`core/entropy.py` (`default_entropy_threshold`, `random_window_entropy`,
`max_window_entropy`) and {gh}`algorithms/unknown_key/entropy_scan.py` (`EntropyScanAlgorithm`).

The threshold scales with the mean entropy of random bytes, not with the
maximum `log2(n)`. The code notes why: near 256 bytes, 90 % of the maximum is
above what a random window scores on average.

## Proof

The finder sets no `proof`, `proof_class` or `verdict`. A hit proves only that
the window's entropy is at or above the threshold. It does not prove that the
bytes are a key, which cipher they serve, or that they are still in use.
[Verify the hit](../user_guide/keyfinders.md#verify-the-hit) with an oracle.

## Parameters

Pass the parameters with `--params` on `memdiver keys scan`. They are read from
`context.extra`.

| Key | Default | Meaning |
|---|---|---|
| `window_sizes` | `[16, 24, 32, 48, 64]` | Window sizes in bytes. Each size is scanned on its own. |
| `entropy_threshold` | `None` | `None` selects the threshold per size (table in the figure). A number applies the same threshold to every size. |
| `step` | `1` | Distance in bytes between two window starts. |

A size or a step below 1 is an error.

## Output

`Match.label = "high_entropy_window"`. `Match.length` is the window size and
`Match.confidence` is the entropy divided by 8. The metadata keys are:

| Key | Meaning |
|---|---|
| `entropy` | Shannon entropy of the window in bits per byte, rounded to 4 places. |
| `window_size` | The window size in bytes. |
| `threshold` | The threshold that the window passed. |

The matches are sorted by offset, then by length. The result's confidence is
the number of matches divided by 10, at most 1.0.

## Compared with entropy_scan

`entropy_window` runs the generic [`entropy_scan`](entropy_scan.md) algorithm
once for each window size. The table shows the differences.

| | `entropy_scan` | `entropy_window` |
|---|---|---|
| Default window sizes | 32, 48 | 16, 24, 32, 48, 64 |
| Default threshold | 4.5 bits/byte for every size | one threshold per size (4.5 at 32 bytes) |
| Overlapping windows | merged across all sizes, one result per group | merged within one size only |
| Label | `high_entropy_{N}B` | `high_entropy_window` |

Because each size is merged on its own, one key region can give hits of
more than one size.

## Traps

- Compressed data, hashes and ciphertext are high-entropy too. Treat each hit
  as a shortlist entry. See [The finders](../user_guide/keyfinders.md#the-finders).
- One key region can give hits of several sizes. Count keys after the oracle,
  not hits.
- A fixed `entropy_threshold` above `log2(n)` cannot pass for `n`-byte windows.
  For example, 4.5 gives no 16-byte hits, because 16 bytes reach at most 4.0.
- Shrink the input before you scan. `--heap-policy user_data` keeps only heap
  user data. See [From a process to a verified key](../user_guide/keyfinders.md#from-a-process-to-a-verified-key).

## Sources and further reading

- Adi Shamir and Nicko van Someren (1999) search large data for keys with a
  statistical test: key material has a higher entropy than the data around it.
  [Playing 'Hide and Seek' with Stored Keys](https://doi.org/10.1007/3-540-48390-X_9)
- Daniel Baier, Alexander Basse, Jan-Niclas Hilgert and Martin Lambertz (2024)
  compare the ways to identify and extract TLS key material in memory.
  [TLS key material identification and extraction in memory: Current state and future challenges](https://doi.org/10.1016/j.fsidi.2024.301766)
