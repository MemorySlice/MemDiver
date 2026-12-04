"""Print a human epilogue on stderr *after* Volatility 3 has rendered a plugin's table.

Volatility 3's CLI renders a plugin's ``TreeGrid`` only after ``run()`` has returned
(``grid = constructed.run(); renderer.render(grid)``), and its renderers collect every row
before printing, so a plugin's generator cannot print anything "after the table". The ``vol``
console script ends with ``sys.exit(main())``, so :mod:`atexit` callbacks still run once the
table is on the terminal: :func:`schedule` queues a text and registers one callback that
writes the queued texts to stderr then.

stdout is never written (it must stay clean for ``-r json`` / ``-r csv``). The callback
flushes stdout first, because a piped stdout is block-buffered and atexit callbacks run before
the interpreter flushes the standard streams; otherwise the epilogue could precede the table.

Modes (:data:`MODES`): ``never`` prints nothing; ``always`` prints unconditionally; ``auto``
prints only when the process is the Volatility 3 CLI (:func:`running_under_vol_cli`) and
stderr is a terminal -- so library use, tests and redirected stderr stay quiet.

Output mode (:func:`text_output_wanted`): a plugin with a human text output returns it only to
the Volatility 3 CLI's default ``quick`` renderer (:func:`cli_renderer` reads ``-r`` from
:data:`sys.argv`); a machine renderer (``-r json`` / ``csv`` / ``pretty``) and library use get
its flat rows instead.

Same import rule as the rest of ``vol3plugins/``: allow-listed standard library only at module
level, so :mod:`atexit` (not on that list) is imported where it is used. ``volatility3.cli`` is
never imported here; it is only looked up in :data:`sys.modules`.
"""
import os
import sys
from typing import List, Optional, TextIO

MODES = ("auto", "always", "never")

_VOL_CLI_MODULE = "volatility3.cli"
_VOL_CLI_SPEC_NAMES = frozenset({_VOL_CLI_MODULE, _VOL_CLI_MODULE + ".__main__"})
_VOL_SCRIPT_NAMES = frozenset({"vol", "vol.py", "vol.exe"})

#: Volatility 3's default renderer, the one a human text output is meant for.
DEFAULT_RENDERER = "quick"
_RENDERER_SHORT = "-r"
_RENDERER_LONG = "--renderer"
#: The shortest ``--renderer`` abbreviation accepted (argparse takes any unique prefix; a
#: shorter one such as ``--re`` would be ambiguous with other vol options).
_RENDERER_MIN_PREFIX = "--rend"

_pending = []  # type: List[str]
_registered = False


def running_under_vol_cli() -> bool:
    """True when the process entry point (``__main__``) is the Volatility 3 CLI."""
    main_module = sys.modules.get("__main__")
    if main_module is None:
        return False
    return (_main_is_vol_entry_point(main_module)
            or _main_spec_is_vol_cli(main_module)
            or _main_is_vol_script(main_module))


def _main_is_vol_entry_point(main_module) -> bool:
    """The ``vol`` console script: ``from volatility3.cli import main``."""
    vol_main = getattr(sys.modules.get(_VOL_CLI_MODULE), "main", None)
    return vol_main is not None and getattr(main_module, "main", None) is vol_main


def _main_spec_is_vol_cli(main_module) -> bool:
    """``python -m volatility3.cli``."""
    spec = getattr(main_module, "__spec__", None)
    return getattr(spec, "name", None) in _VOL_CLI_SPEC_NAMES


def _main_is_vol_script(main_module) -> bool:
    """A source-tree ``vol.py`` (or a ``vol`` / ``vol.exe`` wrapper) that imported the CLI."""
    if _VOL_CLI_MODULE not in sys.modules:
        return False
    path = getattr(main_module, "__file__", None)
    return isinstance(path, str) and os.path.basename(path) in _VOL_SCRIPT_NAMES


def cli_renderer(argv: Optional[List[str]] = None) -> str:
    """The renderer named on the command line (default: ``sys.argv[1:]``), else ``quick``.

    Accepts ``-r X``, ``-rX``, ``--renderer X``, ``--renderer=X`` and the argparse
    abbreviations of ``--renderer`` down to ``--rend``; the last occurrence wins, as in argparse.
    Every argument is scanned (not only the global options before the plugin name): the plugins
    using this have no ``-r`` option of their own, so a ``-r`` anywhere is the renderer's.
    """
    args = list(sys.argv[1:] if argv is None else argv)
    renderer = DEFAULT_RENDERER
    for index, arg in enumerate(args):
        value = _renderer_value(arg, args[index + 1:index + 2])
        if value is not None:
            renderer = value
    return renderer


def _renderer_value(arg: str, following: List[str]) -> Optional[str]:
    """The renderer *arg* names (with its *following* argument), or None if it names none."""
    if arg == _RENDERER_SHORT or _is_renderer_long(arg):
        return following[0] if following else None
    if arg.startswith(_RENDERER_SHORT) and not arg.startswith("--"):
        return arg[len(_RENDERER_SHORT):]
    name, equals, value = arg.partition("=")
    if equals and _is_renderer_long(name):
        return value
    return None


def _is_renderer_long(name: str) -> bool:
    """``--renderer`` or one of its accepted abbreviations (:data:`_RENDERER_MIN_PREFIX`)."""
    return name.startswith(_RENDERER_MIN_PREFIX) and _RENDERER_LONG.startswith(name)


def text_output_wanted() -> bool:
    """Whether a plugin should return its human text output: run from the Volatility 3 CLI
    (:func:`running_under_vol_cli`) with the default ``quick`` renderer."""
    return running_under_vol_cli() and cli_renderer() == DEFAULT_RENDERER


def should_print(mode: str, stream: Optional[TextIO] = None) -> bool:
    """Whether an epilogue in ``mode`` should be printed to ``stream`` (default: stderr)."""
    if mode not in MODES:
        raise ValueError("epilogue mode must be one of %s, not %r" % (", ".join(MODES), mode))
    if mode == "never":
        return False
    if mode == "always":
        return True
    target = sys.stderr if stream is None else stream
    return running_under_vol_cli() and _is_tty(target)


def _is_tty(stream) -> bool:
    """``stream.isatty()``, False for a missing, closed or non-file stream."""
    isatty = getattr(stream, "isatty", None)
    if isatty is None:
        return False
    try:
        return bool(isatty())
    except (OSError, ValueError):
        return False


def schedule(text: str, mode: str = "auto") -> bool:
    """Queue ``text`` for stderr at interpreter exit; return whether it was queued.

    The first queued text registers one :mod:`atexit` callback; later texts are appended and
    printed in order by that same callback. An empty text is never queued.
    """
    if not text or not should_print(mode):
        return False
    _pending.append(text)
    _register_once()
    return True


def _register_once() -> None:
    import atexit
    global _registered
    if not _registered:
        atexit.register(_flush_pending)
        _registered = True


def _flush_pending() -> None:
    """The atexit callback: print and drop every queued text."""
    texts = list(_pending)
    del _pending[:]
    if texts:
        _write_epilogue(texts)


def _write_epilogue(texts: List[str]) -> None:
    """Flush stdout (the rendered table), then write ``texts`` to stderr."""
    _quietly(_flush_stream, sys.stdout)
    _quietly(_write_texts, sys.stderr, texts)


def _flush_stream(stream) -> None:
    if stream is not None:
        stream.flush()


def _write_texts(stream, texts: List[str]) -> None:
    if stream is None:
        return
    for text in texts:
        stream.write(text if text.endswith("\n") else text + "\n")
    stream.flush()


def _quietly(action, *args) -> None:
    """Run ``action``; a closed stream or broken pipe at exit is not worth a traceback."""
    try:
        action(*args)
    except (OSError, ValueError):  # BrokenPipeError is an OSError
        pass


def _reset() -> None:
    """Forget queued texts and the registered callback (for tests)."""
    import atexit
    global _registered
    del _pending[:]
    if _registered:
        atexit.unregister(_flush_pending)
    _registered = False


def flat_columns_requested() -> bool:
    """Whether Volatility was asked to filter the original table columns."""
    return any(name.startswith(arg.partition("=")[0])
               for arg in sys.argv[1:] if arg.startswith("--") and len(arg.partition("=")[0]) > 2
               for name in ("--filters", "--hide-columns"))


def export_hint(mode: str) -> str:
    return ("To export, add --export %s after the plugin name. "
            "Use -o out before the plugin name to choose the output directory." % mode)


def display_path(path: str) -> str:
    """Show paths below the working directory relative to it in terminal reports."""
    try:
        relative = os.path.relpath(path)
    except ValueError:  # another drive on Windows
        return path
    return path if relative.startswith(os.pardir) else relative
