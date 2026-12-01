---
orphan: true
---

# Block consensus engine (moved)

This page moved to the [heap section](../heap/block_consensus.md).

| Old section | New page |
|---|---|
| Inputs | [Block consensus engine: Inputs](../heap/block_consensus.md#inputs) |
| Step 1: pair by signature (`align_blocks`) | [Block consensus engine: Step 1: pair by signature](../heap/block_consensus.md#step-1-pair-by-signature) |
| Step 2: pair duplicates by masked content (`content_align`) | [Block consensus engine: Step 2: pair duplicates by masked content](../heap/block_consensus.md#step-2-pair-duplicates-by-masked-content) |
| Step 3: the reduced heap consensus matrix (`assemble_vector`) | [Block consensus engine: Step 3: the reduced heap consensus matrix](../heap/block_consensus.md#step-3-the-reduced-heap-consensus-matrix) |
| Step 4: one verdict per reference block (`classify_blocks`) | [Block consensus engine: Step 4: one verdict for each reference block](../heap/block_consensus.md#step-4-one-verdict-for-each-reference-block) |
| Step 5: back to the reference dump (`translate_regions`) | [Block consensus engine: Step 5: back to the reference dump](../heap/block_consensus.md#step-5-back-to-the-reference-dump) |
| What `candidates.json` holds | [Block consensus engine: candidates.json](../heap/block_consensus.md#candidatesjson) |
| Worked example | [Block consensus engine: Worked example](../heap/block_consensus.md#worked-example) |
| Pseudo-code | [Block consensus engine: Pseudo-code](../heap/block_consensus.md#pseudo-code) |
| Limits and pitfalls | [Block consensus engine: Limits](../heap/block_consensus.md#limits) |
| Source map | [Block consensus engine: Reference](../heap/block_consensus.md#reference) |

```{raw} html
<script>
(function(){var m={"inputs":"../heap/block_consensus.html#inputs","step-1-pair-by-signature-align-blocks":"../heap/block_consensus.html#step-1-pair-by-signature","step-2-pair-duplicates-by-masked-content-content-align":"../heap/block_consensus.html#step-2-pair-duplicates-by-masked-content","step-3-the-reduced-heap-consensus-matrix-assemble-vector":"../heap/block_consensus.html#step-3-the-reduced-heap-consensus-matrix","step-4-one-verdict-per-reference-block-classify-blocks":"../heap/block_consensus.html#step-4-one-verdict-for-each-reference-block","step-5-back-to-the-reference-dump-translate-regions":"../heap/block_consensus.html#step-5-back-to-the-reference-dump","what-candidates-json-holds":"../heap/block_consensus.html#candidates-json","worked-example":"../heap/block_consensus.html#worked-example","pseudo-code":"../heap/block_consensus.html#pseudo-code","limits-and-pitfalls":"../heap/block_consensus.html#limits","source-map":"../heap/block_consensus.html#reference"};
var h=location.hash.slice(1); location.replace(m[h]||"../heap/block_consensus.html");})();
</script>
<noscript><p>This page moved. Go to <a href="../heap/block_consensus.html">the heap section</a>.</p></noscript>
```
