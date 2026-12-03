"""Tests for the stderr epilogue printed after Volatility 3's table (vol3plugins/memdiver/cli_epilogue.py)."""
import atexit
import importlib.util
import io
import subprocess
import sys
import types

import pytest

from memdiver.vol3plugins.memdiver import cli_epilogue as EP

VOL_CLI = "volatility3.cli"


@pytest.fixture(autouse=True)
def registrations(monkeypatch):
    """Isolate module state and capture atexit registrations instead of performing them."""
    calls = []
    EP._reset()
    monkeypatch.setattr(atexit, "register", calls.append)
    yield calls
    EP._reset()


def _fake_main(monkeypatch, **attrs):
    module = types.ModuleType("__main__")
    for name, value in attrs.items():
        setattr(module, name, value)
    monkeypatch.setitem(sys.modules, "__main__", module)
    return module


def _fake_vol_cli(monkeypatch):
    cli = types.ModuleType(VOL_CLI)
    cli.main = lambda: None
    monkeypatch.setitem(sys.modules, VOL_CLI, cli)
    return cli


def _as_vol_console_script(monkeypatch):
    _fake_main(monkeypatch, main=_fake_vol_cli(monkeypatch).main)


class _Stream:
    """A text stream that records calls into a shared log."""

    def __init__(self, name, log, tty=False, fail=None):
        self.name, self.log, self.tty, self.fail = name, log, tty, fail

    def isatty(self):
        return self.tty

    def write(self, text):
        self._maybe_fail()
        self.log.append((self.name, "write", text))

    def flush(self):
        self._maybe_fail()
        self.log.append((self.name, "flush"))

    def _maybe_fail(self):
        if self.fail is not None:
            raise self.fail


def _install_streams(monkeypatch, out_fail=None, err_fail=None, err_tty=False):
    log = []
    monkeypatch.setattr(sys, "stdout", _Stream("stdout", log, fail=out_fail))
    monkeypatch.setattr(sys, "stderr", _Stream("stderr", log, tty=err_tty, fail=err_fail))
    return log


def _stderr_writes(log):
    return [entry[2] for entry in log if entry[:2] == ("stderr", "write")]


# --- running_under_vol_cli ---------------------------------------------------------------------

def test_false_under_pytest():
    assert EP.running_under_vol_cli() is False


def test_vol_console_script_entry_point_is_detected(monkeypatch):
    _as_vol_console_script(monkeypatch)
    assert EP.running_under_vol_cli() is True


def test_a_different_main_function_is_not_vol(monkeypatch):
    _fake_vol_cli(monkeypatch)
    _fake_main(monkeypatch, main=lambda: None)
    assert EP.running_under_vol_cli() is False


def test_main_attribute_without_imported_vol_cli_is_not_vol(monkeypatch):
    monkeypatch.delitem(sys.modules, VOL_CLI, raising=False)
    _fake_main(monkeypatch, main=lambda: None)
    assert EP.running_under_vol_cli() is False


@pytest.mark.parametrize("spec_name", ["volatility3.cli", "volatility3.cli.__main__"])
def test_python_dash_m_vol_cli_is_detected(monkeypatch, spec_name):
    _fake_main(monkeypatch, __spec__=types.SimpleNamespace(name=spec_name))
    assert EP.running_under_vol_cli() is True


@pytest.mark.parametrize("spec_name", ["pytest.__main__", "volatility3", "volatility3.cli.volshell"])
def test_other_dash_m_modules_are_not_vol(monkeypatch, spec_name):
    _fake_main(monkeypatch, __spec__=types.SimpleNamespace(name=spec_name))
    assert EP.running_under_vol_cli() is False


@pytest.mark.parametrize("path", ["/src/volatility3/vol.py", "/venv/bin/vol", "/venv/Scripts/vol.exe"])
def test_vol_script_that_imported_the_cli_is_detected(monkeypatch, path):
    _fake_vol_cli(monkeypatch)
    _fake_main(monkeypatch, __file__=path)
    assert EP.running_under_vol_cli() is True


def test_vol_script_name_without_imported_cli_is_not_vol(monkeypatch):
    monkeypatch.delitem(sys.modules, VOL_CLI, raising=False)
    _fake_main(monkeypatch, __file__="/src/volatility3/vol.py")
    assert EP.running_under_vol_cli() is False


@pytest.mark.parametrize("path", ["/usr/bin/volatility", "/src/volshell.py", None])
def test_other_scripts_are_not_vol(monkeypatch, path):
    _fake_vol_cli(monkeypatch)
    _fake_main(monkeypatch, __file__=path)
    assert EP.running_under_vol_cli() is False


def test_missing_main_module_is_not_vol(monkeypatch):
    monkeypatch.delitem(sys.modules, "__main__")
    assert EP.running_under_vol_cli() is False


def test_detection_does_not_import_the_vol_cli(monkeypatch):
    monkeypatch.delitem(sys.modules, VOL_CLI, raising=False)
    EP.running_under_vol_cli()
    assert VOL_CLI not in sys.modules


# --- should_print ------------------------------------------------------------------------------

def _tty(value=True):
    return types.SimpleNamespace(isatty=lambda: value)


def test_modes_constant():
    assert EP.MODES == ("auto", "always", "never")


def test_never_is_false_even_on_vol_with_a_terminal(monkeypatch):
    _as_vol_console_script(monkeypatch)
    assert EP.should_print("never", _tty()) is False


def test_always_is_true_without_vol_or_terminal():
    assert EP.should_print("always", _tty(False)) is True


def test_auto_needs_vol_and_a_terminal(monkeypatch):
    assert EP.should_print("auto", _tty()) is False
    _as_vol_console_script(monkeypatch)
    assert EP.should_print("auto", _tty()) is True
    assert EP.should_print("auto", _tty(False)) is False


def test_auto_defaults_to_stderr(monkeypatch):
    _as_vol_console_script(monkeypatch)
    _install_streams(monkeypatch, err_tty=True)
    assert EP.should_print("auto") is True
    _install_streams(monkeypatch, err_tty=False)
    assert EP.should_print("auto") is False


def test_auto_guards_missing_and_closed_streams(monkeypatch):
    _as_vol_console_script(monkeypatch)
    closed = io.StringIO()
    closed.close()
    assert EP.should_print("auto", closed) is False
    assert EP.should_print("auto", object()) is False
    assert EP.should_print("auto", types.SimpleNamespace(isatty=_raise_oserror)) is False
    monkeypatch.setattr(sys, "stderr", None)
    assert EP.should_print("auto") is False


def _raise_oserror():
    raise OSError("gone")


def test_unknown_mode_is_rejected():
    with pytest.raises(ValueError, match="auto, always, never"):
        EP.should_print("sometimes")


# --- schedule ----------------------------------------------------------------------------------

def test_schedule_never_registers_nothing(registrations):
    assert EP.schedule("summary", "never") is False
    assert registrations == []


def test_schedule_auto_under_pytest_registers_nothing(registrations):
    assert EP.schedule("summary") is False
    assert registrations == []


def test_schedule_skips_empty_text(registrations):
    assert EP.schedule("", "always") is False
    assert registrations == []


def test_schedule_registers_once_and_prints_texts_in_order(registrations, monkeypatch):
    assert EP.schedule("first\n", "always") is True
    assert EP.schedule("second", "always") is True
    assert registrations == [EP._flush_pending]
    log = _install_streams(monkeypatch)
    registrations[0]()
    assert _stderr_writes(log) == ["first\n", "second\n"]


def test_schedule_auto_on_vol_with_terminal(registrations, monkeypatch):
    _as_vol_console_script(monkeypatch)
    _install_streams(monkeypatch, err_tty=True)
    assert EP.schedule("summary") is True
    assert registrations == [EP._flush_pending]


def test_stdout_is_flushed_before_stderr_is_written(registrations, monkeypatch):
    EP.schedule("summary", "always")
    log = _install_streams(monkeypatch)
    registrations[0]()
    assert log == [("stdout", "flush"), ("stderr", "write", "summary\n"), ("stderr", "flush")]


def test_callback_drains_the_queue(registrations, monkeypatch):
    EP.schedule("summary", "always")
    log = _install_streams(monkeypatch)
    registrations[0]()
    registrations[0]()
    assert _stderr_writes(log) == ["summary\n"]


def test_reset_allows_a_new_registration(registrations):
    EP.schedule("one", "always")
    EP._reset()
    EP.schedule("two", "always")
    assert registrations == [EP._flush_pending, EP._flush_pending]
    assert EP._pending == ["two"]


@pytest.mark.parametrize("error", [BrokenPipeError(), ValueError("I/O on closed file")])
def test_broken_stderr_is_swallowed(registrations, monkeypatch, error):
    EP.schedule("summary", "always")
    _install_streams(monkeypatch, err_fail=error)
    registrations[0]()


def test_broken_stdout_still_prints_the_epilogue(registrations, monkeypatch):
    EP.schedule("summary", "always")
    log = _install_streams(monkeypatch, out_fail=BrokenPipeError())
    registrations[0]()
    assert _stderr_writes(log) == ["summary\n"]


def test_missing_std_streams_are_tolerated(registrations, monkeypatch):
    EP.schedule("summary", "always")
    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", None)
    registrations[0]()


# --- end to end (real atexit, real pipes) ------------------------------------------------------

_E2E_SCRIPT = r"""
import importlib.util, sys, types

def main():
    pass

cli = types.ModuleType("volatility3.cli")
cli.main = main
sys.modules["volatility3.cli"] = cli
sys.modules["__main__"].main = cli.main

spec = importlib.util.spec_from_file_location("cli_epilogue", sys.argv[1])
ep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ep)
assert ep.running_under_vol_cli()
scheduled = [ep.schedule(text, sys.argv[2]) for text in ("EPILOGUE one", "EPILOGUE two")]
print("TABLE row")
print("scheduled=%s" % scheduled)
"""


def _run_e2e(mode):
    proc = subprocess.run([sys.executable, "-I", "-c", _E2E_SCRIPT, EP.__file__, mode],
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                          timeout=60, cwd="/")
    assert proc.returncode == 0, proc.stdout
    return proc.stdout


def test_end_to_end_epilogue_follows_the_piped_table():
    out = _run_e2e("always")
    assert out == "TABLE row\nscheduled=[True, True]\nEPILOGUE one\nEPILOGUE two\n"


def test_end_to_end_auto_is_silent_when_stderr_is_not_a_terminal():
    assert _run_e2e("auto") == "TABLE row\nscheduled=[False, False]\n"


def test_end_to_end_real_vol_entry_point_is_detected():
    if importlib.util.find_spec("volatility3") is None:
        pytest.skip("volatility3 is not installed")
    script = ("import importlib.util, sys\n"
              "from volatility3.cli import main\n"
              "spec = importlib.util.spec_from_file_location('cli_epilogue', sys.argv[1])\n"
              "ep = importlib.util.module_from_spec(spec)\n"
              "spec.loader.exec_module(ep)\n"
              "print(ep.running_under_vol_cli())\n")
    proc = subprocess.run([sys.executable, "-I", "-c", script, EP.__file__],
                          capture_output=True, text=True, timeout=120, cwd="/")
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert proc.stdout.strip().splitlines()[-1] == "True"


# --------------------------------------------------------------------------- renderer / output mode

@pytest.mark.parametrize("argv, expected", [
    ([], "quick"),
    (["-f", "x.msl", "memdiver.ssh.SSHKeys"], "quick"),
    (["-r", "json", "-f", "x.msl", "plugin"], "json"),
    (["-rcsv", "plugin"], "csv"),
    (["--renderer", "pretty", "plugin"], "pretty"),
    (["--renderer=json", "plugin"], "json"),
    (["--rend", "csv", "plugin"], "csv"),
    (["--rende=pretty", "plugin"], "pretty"),
    (["-r", "json", "--renderer", "quick", "plugin"], "quick"),   # the last one wins
    (["--renderer=csv", "-r", "pretty"], "pretty"),
    (["plugin", "-r"], "quick"),                                  # no value: ignored
    (["--ren", "json", "plugin"], "quick"),                       # too short a prefix
    (["--re=json", "plugin"], "quick"),
    (["--render-x", "json"], "quick"),                            # not a prefix of --renderer
    (["--regex", "-r"], "quick"),
])
def test_cli_renderer(argv, expected):
    assert EP.cli_renderer(argv) == expected


def test_cli_renderer_reads_sys_argv(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["vol", "-q", "-r", "json", "-f", "x", "p"])
    assert EP.cli_renderer() == "json"
    monkeypatch.setattr(sys, "argv", ["vol", "-f", "x", "p"])
    assert EP.cli_renderer() == "quick"


@pytest.mark.parametrize("on_vol, argv, expected", [
    (True, ["vol", "-f", "x", "p"], True),
    (True, ["vol", "-r", "quick", "-f", "x", "p"], True),
    (True, ["vol", "-r", "json", "-f", "x", "p"], False),
    (True, ["vol", "--renderer=pretty", "p"], False),
    (False, ["pytest"], False),
])
def test_text_output_wanted(monkeypatch, on_vol, argv, expected):
    monkeypatch.setattr(EP, "running_under_vol_cli", lambda: on_vol)
    monkeypatch.setattr(sys, "argv", argv)
    assert EP.text_output_wanted() is expected


def test_text_output_not_wanted_under_pytest():
    assert EP.text_output_wanted() is False
