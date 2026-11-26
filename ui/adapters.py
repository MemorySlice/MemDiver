"""Framework-agnostic rendering adapters.

Views call these helpers instead of framework-specific APIs.
The active framework is auto-detected at import time.
"""

import logging

logger = logging.getLogger("memdiver.ui.adapters")

# Detect available frameworks
_MARIMO = False

try:
    import marimo as _mo
    _MARIMO = True
except ImportError:
    pass


def render_html(html_content: str, framework: str = "auto"):
    """Wrap HTML for Marimo or return the original string."""
    fw = _resolve(framework)
    if fw == "marimo":
        return _mo.Html(html_content)
    return html_content


def render_plotly(fig, framework: str = "auto"):
    """Wrap the figure for Marimo or return the original figure."""
    fw = _resolve(framework)
    if fw == "marimo":
        return _mo.ui.plotly(fig)
    return fig


def _resolve(framework: str) -> str:
    """Resolve 'auto' to the available framework."""
    if framework != "auto":
        return framework
    if _MARIMO:
        return "marimo"
    return "raw"
