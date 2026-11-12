"""Which plugin arguments vol reads as GLOBAL options (``refuse_global_options``).

The refusal must match vol's own two-parse argv handling exactly (see the notes
on ``engine.vol3_subproc._FIRST_PARSE_OPTIONS``): refuse what vol ACTS on as a
global even after the plugin name, accept what vol hands to the plugin. Three
layers of proof:

* table tests over the resolver (both directions, values and clusters too);
* a drift guard that re-reads every available vol's ``cli/__init__.py`` source
  (2.27.0 on PATH, 2.28.2 via ``MEMDIVER_VOL3_ALT_VOL_PY``) for the options it
  defines before its first ``parse_known_args`` and the ``partial_args.<dest>``
  it acts on;
* the real ``vol`` on PATH running a probe plugin that echoes ``--output`` /
  ``--filter`` / ``--save`` / ``--hide`` back, through MemDiver's exec path.
"""

from __future__ import annotations

import ast
import gzip
import os
import re
import shutil
import sys
from pathlib import Path

import pytest

from memdiver.engine import vol3_subproc
from memdiver.engine.vol3_subproc import first_parse_dests, refuse_global_options

REPO = Path(__file__).resolve().parents[1]

REFUSED = [
    ["-p", "/x"], ["-p/x"], ["-p=/x"], ["-qp/x"], ["-vqp/x"], ["-q=p/x"], ["-s", "/x"],
    ["-l", "/x.log"], ["-u", "http://x"], ["--log", "/x"], ["--lo=/x"], ["--plug", "/x"],
    ["--sym=/x"], ["--cache", "/x"], ["--clear"], ["--off"], ["--remote", "u"],
    ["--para", "off"], ["--he"], ["-qh"], ["-v"], ["-vv"], ["--verb"], ["--"],
    # values are parsed by vol's first parse as well (measured: ``--hide -p<dir>`` imports)
    ["--pid", "-p/x"], ["--hide", "-p/x"], ["--pid", "--log=/x"],
    # ambiguous abbreviations that include an acted-on global (vol aborts on them)
    ["--c"], ["--s"], ["--p"], ["--o"],
]

ACCEPTED = [
    ["--output", "o"], ["--filter", "f"], ["--filters", "f"], ["--save", "s"], ["--hide"],
    ["--hide-columns", "x"], ["--verbose"], ["--write"], ["--render", "json"],
    ["--output-dir", "/x"], ["--config", "/x"], ["-o", "/x"], ["-f", "/x"], ["-qo/x"],
    ["--help"], ["-h"], ["--pid", "-1"], ["-5"], ["-"], ["-x"], ["--btf-method=auto"],
    ["--f"],  # ambiguous file/filters: vol aborts, but neither is acted on early
]


@pytest.mark.parametrize("args", REFUSED, ids=lambda a: " ".join(a))
def test_globals_vol_acts_on_after_the_plugin_are_refused(args):
    with pytest.raises(ValueError, match="GLOBAL"):
        refuse_global_options(args)


@pytest.mark.parametrize("args", ACCEPTED, ids=lambda a: " ".join(a))
def test_tokens_vol_hands_to_the_plugin_are_accepted(args):
    refuse_global_options(args)


def test_resolver_follows_argparse_clusters_and_abbreviations():
    assert first_parse_dests("-qp/x") == {"quiet", "plugin_dirs"}
    assert first_parse_dests("-op/x") == {"output_dir"}  # -o takes the rest as its value
    assert first_parse_dests("--output") == {"output_dir"}
    assert first_parse_dests("--verbose") == set()  # not a prefix of --verbosity
    assert first_parse_dests("--s") == {"symbol_dirs", "save_config"}
    assert first_parse_dests("--pid") == set() and first_parse_dests("--help") == set()


def test_a_very_long_short_cluster_is_resolved_without_recursion():
    long_cluster = "-" + "q" * 5000
    assert first_parse_dests(long_cluster) == {"quiet"}
    assert first_parse_dests(long_cluster + "v") == {"quiet", "verbosity"}
    refuse_global_options([long_cluster])  # -q is not acted on in vol's first parse
    with pytest.raises(ValueError, match="plugin_dirs"):
        refuse_global_options([long_cluster + "p/x"])


# -- drift guard against the real vol sources ------------------------------------------

def _cli_sources():
    found = []
    vol = shutil.which("vol")
    if vol:
        head = Path(vol).read_text(errors="replace").splitlines()[0]
        python = head[2:].strip() if head.startswith("#!") else ""
        lib = Path(python).parent.parent / "lib"
        found += sorted(lib.glob("python3*/site-packages/volatility3/cli/__init__.py"))
    alt = os.environ.get("MEMDIVER_VOL3_ALT_VOL_PY", "")
    if alt and Path(alt).is_file():
        found.append(Path(alt).parent / "volatility3" / "cli" / "__init__.py")
    return [f for f in found if f.is_file()]


def _options_defined_before(text: str, line: int) -> set:
    """Option strings of every ``add_argument(...)`` call (groups too) above *line*."""
    found = set()
    for node in ast.walk(ast.parse(text)):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr == "add_argument" and node.lineno < line):
            found |= {a.value for a in node.args
                      if isinstance(a, ast.Constant) and str(a.value).startswith("-")}
    return found


@pytest.mark.parametrize("source", _cli_sources(), ids=str)
def test_first_parse_table_matches_the_vol_source(source):
    text = source.read_text()
    first = text[:text.index("parser.parse_known_args(")].count("\n") + 1
    defined = _options_defined_before(text, first)
    assert defined == set(vol3_subproc._FIRST_PARSE_OPTIONS), defined ^ set(
        vol3_subproc._FIRST_PARSE_OPTIONS)
    subparsers = text.index("add_subparsers(")
    acted_on = set(re.findall(r"partial_args\.(\w+)", text[:subparsers]))
    assert acted_on, source
    assert acted_on <= vol3_subproc._EARLY_EFFECTIVE, acted_on


# -- the real vol ---------------------------------------------------------------------

PROBE = '''\
from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements


class Probe(interfaces.plugins.PluginInterface):
    """Echo plugin options back as one row."""
    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)
    NAMES = ("output", "filter", "save", "hide")

    @classmethod
    def get_requirements(cls):
        return [requirements.TranslationLayerRequirement(name="primary", description="x")] + [
            requirements.StringRequirement(name=n, optional=True, default="", description=n)
            for n in cls.NAMES]

    def run(self):
        row = tuple(str(self.config.get(n, "")) for n in self.NAMES)
        return renderers.TreeGrid([(n, str) for n in self.NAMES], iter([(0, row)]))
'''


@pytest.mark.skipif(shutil.which("vol") is None, reason="needs stock vol on PATH")
def test_real_vol_routes_prefix_sharing_plugin_flags_to_the_plugin(tmp_path):
    from memdiver.app.tools_vol3_dev import vol3_exec_result

    image = tmp_path / "gocryptfs_aes.msl"
    with gzip.open(REPO / "samples" / "gocryptfs_aes.msl.gz") as src, image.open("wb") as dst:
        shutil.copyfileobj(src, dst)
    plugins = tmp_path / "probe"
    plugins.mkdir()
    (plugins / "probe.py").write_text(PROBE)
    args = ["--output", "O", "--filter", "F", "--save", "S", "--hide", "H"]
    payload = vol3_exec_result("probe.Probe", str(image), plugin_dirs=[str(plugins)],
                               args=args, vol_bin=shutil.which("vol"),
                               vol_python=sys.executable, timeout_s=300).payload
    assert payload["ok"] is True, payload.get("stderr_tail")
    row = payload["rows"][0]
    assert (row["output"], row["filter"], row["save"], row["hide"]) == ("O", "F", "S", "H")
