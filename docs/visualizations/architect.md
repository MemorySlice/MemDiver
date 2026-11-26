# Pattern Architect

:::{admonition} Available in
:class: tip
**Web UI** (bottom tab **Architect**, in Exploration mode)
:::

Use Pattern Architect to build a reusable signature from a verified memory
region. Select Manual or Auto mode. Choose an export format after MemDiver
generates the pattern.

- **YARA rule** — wildcarded hex pattern with `meta` attributes.
- **JSON signature** — `pattern_loader`-compatible schema matching what `algorithms/patterns/*.json` consumes.
- **Volatility3 plugin** — ready-to-load Python plugin for offline memory forensics.

Backed by `POST /api/architect/check-static`, `/generate-pattern`, `/export`.

## Workflow

1. Select a region in the hex viewer (or trust the Auto-Detect slider).
2. Run the static check — bytes that are identical across all dumps become the literal part of the pattern.
3. Generate — variable bytes become wildcards (`??`).
4. Export as YARA / JSON / Vol3.

See also: [](../architecture/architect.md).
