# user_regex

**Mode:** `unknown_key` &nbsp;·&nbsp; **File:** `algorithms/unknown_key/user_regex.py`

Search the dump bytes with Python regular expressions. Each result is a
`Match` with the name of the pattern that matched.

## Parameters (read from `context.extra`)

| Key | Shape |
|---|---|
| `user_patterns` | `[{"name": "<label>", "regex": "<python-re>"}]` |

## When to use

- Finding printable markers (library banners, server certificates as strings).
- Quick checks for magic bytes / framing before reaching for a structured algorithm.
- Ad-hoc triage in Marimo / the web UI.
