---
myst:
  html_meta:
    "description lang=en": "Volatility 3 plugin suite for secrets in memory: dm-crypt/LUKS, WireGuard, keyring, fscrypt, eCryptfs, SSH, a .msl layer and plugin synthesis."
---

# Volatility 3 plugins

Use these Volatility 3 plugins to inspect memory for cryptographic key
material and examine the evidence for each candidate. The synthesis workflow
uses findings from process captures to build a standalone plugin.

## Get started

- [Overview](README.md) lists the plugins and includes a quick start with small samples.
- [Usage](USAGE.md) shows how to load symbols, run a plugin, and find its output.
- [Worked examples](https://github.com/MemorySlice/MemDiver/blob/main/vol3plugins/VALIDATION.md) show how to recover keys and confirm the result with captured traffic, encrypted files, or a separate process capture.

## Plugin reference

- [Plugin options and outputs](USAGE.md#plugins)
- [Supported versions, kernels, and platforms](COMPATIBILITY.md)
- [Reference captures and recorded results](VALIDATION.md)

## How the plugins work

- [Verification checks](TECHNICAL_DETAILS.md)
- [Process slices as Volatility layers](MSL_LAYER.md)
- [Comparing sibling processes](SIBLINGS.md)
- [Learning pointer paths](POINTER_PATHS.md)
- [Generating a standalone plugin](SYNTHESIS.md)
- [Upstream five-level paging support](UPSTREAM.md)

```{toctree}
:maxdepth: 2
:hidden:

README
USAGE
TECHNICAL_DETAILS
SYNTHESIS
SIBLINGS
POINTER_PATHS
MSL_LAYER
VALIDATION
COMPATIBILITY
UPSTREAM
```
