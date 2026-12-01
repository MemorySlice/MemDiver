# Writing style

The MemDiver documentation follows ASD-STE100 (Simplified Technical English).
These rules make the pages easy to read and easy to translate.
Apply them to every page in `docs/`.

## Sentences and paragraphs

- Write a procedural sentence with a maximum of 20 words.
- Write a descriptive sentence with a maximum of 25 words.
- Write a maximum of 6 sentences in one paragraph.
- Give one instruction in each sentence.
- Use the imperative for procedures, for example "Run ..." or "Select ...".
- Use the active voice and the present tense.
- Use articles ("the", "a").
- Do not use semicolons in prose. Write two sentences.
  Code blocks and inline code can contain semicolons.
- Use a maximum of one em dash in a paragraph. Prefer a period or a colon.

## Structure

- Use a table to compare items.
- Use a numbered list for a procedure.
- Keep headings short and descriptive.

## Words to avoid

Do not use marketing words.
Do not use `powerful`, `seamless`, `robust`, `comprehensive`, `simply`, `just`, or `easily`.
Do not use `leverage`, `crucial`, `vital`, `delve`, `effortless`, `cutting-edge`, or `state-of-the-art`.

Do not use internal validation words.
This includes claim IDs and the words `gate`, `strict run`, `claim row`, and `wave`.
The reader does not know these words.

## Terms

One word has one meaning. Use these terms in the same way on all pages.

| Term | Meaning |
| --- | --- |
| dump | One memory capture. |
| allocator | The memory allocator of a process, for example glibc ptmalloc2 or the Go runtime. |
| heap method | The reduction method for heap memory: `scudo`, `windows_heap`, `go_heap`, or `positional`. |
| block | One allocator chunk or slot. |
| candidate | A byte range that can contain a key. |

## Page pattern: hub and sub-pages

Give each topic one hub page.
The hub page explains the concept and shows one concept figure.
Give each variant of the topic its own sub-page.
For example, the heap section has one sub-page for each allocator.
Link each sub-page from the hub page.

## Figures

Draw each figure in TikZ.
Put the TikZ source in `docs/figures_src/<section>/<name>.tex`.
Put the rendered SVG in `docs/_static/figures/<section>/<name>.svg`.
Commit both files.

Add a figure to a page with a MyST `figure` directive:

```markdown
:::{figure} ../_static/figures/heap/NAME.svg
:alt: Short description of the figure

One-sentence caption.
:::
```

Give each figure an `:alt:` text and a one-sentence caption.
Refer to the figure in the text of the page.

Run this command before you submit a change:

```bash
python scripts/build_doc_figures.py --check
```

The check does not need LaTeX.
It fails when a source has no SVG, or when an SVG has no source.
It also fails when no page refers to an SVG.

## Facts

Every fact on a page must agree with the code.
Read the code before you write about a command, a flag, an API field, or a UI label.
Copy names exactly from the code.
Do not invent command output. Run the command and copy the real output.
When the code changes, update the page in the same change.

## Build

Build the documentation with warnings as errors:

```bash
python -m sphinx -W --keep-going -b html docs docs/_build/html
```

Fix each warning. Do not suppress a warning.
