"""Score the relative strength of analysis matches.

Count-based scores saturate at the configured count. Regular
expression scores can use pattern specificity and match density.
These scores are ranking signals. Verify the underlying evidence
before interpreting a high score as a confirmed finding.
"""

# Number of literal (non-metacharacter) bytes at or above which a pattern is
# treated as "fully specific" (specificity contribution saturates at 1.0).
LITERAL_SATURATION = 8

# Extra specificity granted when an anchor (^, $, or \b) is present, reflecting
# that anchored patterns are more discriminating than free-floating ones.
ANCHOR_BONUS = 0.15

# Match-coverage fraction at which ``density_penalty`` reaches 0.0. A pattern
# whose matches cover this fraction (or more) of the dump is considered too
# broad to be useful and is fully penalized.
DENSITY_CEILING = 0.5

# Regex metacharacters that do not contribute to literal specificity.
_META = set(". ^ $ * + ? { } [ ] ( ) | \\".split())


def count_confidence(n: int, *, saturation: int = 10) -> float:
    """Legacy count-based confidence: ``min(n / saturation, 1.0)``.

    The default ``saturation=10`` reproduces the historical
    ``min(total / 10.0, 1.0)`` numbers exactly. Negative counts clamp to 0.0.
    """
    if n <= 0:
        return 0.0
    return round(min(n / saturation, 1.0), 4)


def regex_specificity(pattern: str) -> float:
    """Score the lexical specificity of a regular expression.

    Count non-metacharacter characters up to the configured limit.
    Add a bonus when the string contains an anchor token. Empty
    input scores zero.
    """
    if not pattern:
        return 0.0

    literals = sum(1 for ch in pattern if ch not in _META)
    spec = min(literals / LITERAL_SATURATION, 1.0)

    if "^" in pattern or "$" in pattern or "\\b" in pattern:
        spec = min(spec + ANCHOR_BONUS, 1.0)

    return round(spec, 4)


def density_penalty(matched_bytes: int, total_bytes: int, *, ceiling: float = DENSITY_CEILING) -> float:
    """Return ``max(0.0, 1.0 - density / ceiling)``.

    ``density = matched_bytes / total_bytes``. Returns 0.0 when
    ``total_bytes <= 0``. Patterns covering a large fraction of the dump are
    penalized toward 0.0; patterns covering at or above ``ceiling`` get 0.0.
    """
    if total_bytes <= 0:
        return 0.0

    density = matched_bytes / total_bytes
    penalty = max(0.0, 1.0 - density / ceiling)
    return round(penalty, 4)
