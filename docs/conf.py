"""Sphinx configuration for MemDiver documentation."""

from __future__ import annotations

import os
import sys
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _version

sys.path.insert(0, os.path.abspath(".."))

project = "MemDiver"
author = "MemorySlice contributors"
copyright = "2024-present, MemorySlice contributors"

try:
    release = _version("memdiver")
except PackageNotFoundError:
    release = "0.0.0+unknown"
version = ".".join(release.split(".")[:2])

language = "en"
locale_dirs = ["locales/"]
gettext_compact = False

extensions = [
    "myst_parser",
    "sphinx.ext.autodoc",
    "sphinx.ext.autosummary",
    "sphinx.ext.napoleon",
    "sphinx.ext.viewcode",
    "sphinx.ext.intersphinx",
    "sphinx.ext.githubpages",
    "sphinx.ext.extlinks",
    "sphinx_copybutton",
    "sphinx_design",
    "sphinxarg.ext",
    "sphinxcontrib.mermaid",
]

source_suffix = {".rst": "restructuredtext", ".md": "markdown"}
# dev/ and issue-drafts/ hold internal working notes (session handoffs,
# audits, issue drafts) that are not part of the published site.
exclude_patterns = [
    "_build",
    "Thumbs.db",
    ".DS_Store",
    "screenshots",
    "dev",
    "issue-drafts",
    # TikZ figure sources; the rendered SVGs live in _static/figures/.
    "figures_src",
    # Internal UI-redesign screenshot review; not part of the published site.
    "design/capture-workflow-visual-review.md",
    "design/capture-workflow-review",
]

# sphinxcontrib-mermaid 1.0.0 defaults to mermaid 11.2.0, which measures
# wrapped labels (lines wider than 200px) as 0x0 in Firefox and draws them as
# empty boxes. Fixed upstream in 11.3; stay on 11.x (12.x re-flows labels).
mermaid_version = "11.12.2"

myst_enable_extensions = [
    "colon_fence",
    "deflist",
    "attrs_inline",
    "attrs_block",
    "fieldlist",
    "tasklist",
    "substitution",
    "linkify",
    "smartquotes",
]
myst_heading_anchors = 3

html_theme = "sphinx_rtd_theme"
html_theme_options = {
    "logo_only": False,
    "prev_next_buttons_location": "bottom",
    "collapse_navigation": False,
    "sticky_navigation": True,
    "navigation_depth": 4,
    "style_nav_header_background": "#0b0d10",
}
html_static_path = ["_static"]
html_css_files = ["custom.css"]
html_logo = "_static/logo_simple.svg"
html_favicon = "_static/favicon.ico"
html_title = "MemDiver Documentation"
html_baseurl = "https://memoryslice.github.io/MemDiver/"
html_show_sphinx = False
html_copy_source = False

napoleon_google_docstring = True
napoleon_numpy_docstring = False
napoleon_use_rtype = False
napoleon_include_init_with_doc = False

autodoc_default_options = {
    "members": True,
    "undoc-members": False,
    "show-inheritance": True,
    "member-order": "bysource",
    "exclude-members": "__weakref__,__dict__,__module__",
}
autodoc_typehints = "description"
autodoc_class_signature = "separated"
autodoc_preserve_defaults = True
autodoc_mock_imports = [
    "numpy",
    "frida_tools",
    "memslicer",
    "duckdb",
    "ibis",
    "polars",
    "blake3",
    "zstandard",
    "lz4",
    "pyahocorasick",
    "kaitaistruct",
    "marimo",
    "uvicorn",
    "fastapi",
    "mcp",
]
autosummary_generate = True
add_module_names = False

intersphinx_mapping = {
    "python": ("https://docs.python.org/3", None),
    "numpy": ("https://numpy.org/doc/stable/", None),
    "pydantic": ("https://pydantic.dev/docs/validation/latest/", None),
}
extlinks = {
    "gh": ("https://github.com/MemorySlice/MemDiver/blob/main/%s", "%s"),
    "issue": ("https://github.com/MemorySlice/MemDiver/issues/%s", "#%s"),
}


def _viewcode_namedtuple_source(_app, module_name, full_name):
    """Keep generated named tuple constructors in their declaring module."""
    if not module_name or not full_name or not full_name.endswith(".__new__"):
        return None
    cls = getattr(sys.modules.get(module_name), full_name.removesuffix(".__new__"), None)
    constructor = getattr(cls, "__new__", None)
    if (getattr(constructor, "__module__", None) or "").startswith("namedtuple_"):
        return module_name
    return None


def setup(app):
    """Connect the source-link resolver for generated constructors."""
    app.connect("viewcode-follow-imported", _viewcode_namedtuple_source)
