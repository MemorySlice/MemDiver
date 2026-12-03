"""Installation hints for missing Python packages and native components.

For an optional package, name the extra that supplies it. For a missing
base dependency, give the reinstall command. Some legacy extra names still
resolve but add no dependencies. For an unusable native component, give
the action for that component.

The capture backends (``frida-tools`` and ``memslicer``) ship in the
``capture`` extra, not the base install.
"""

from __future__ import annotations

#: Optional-dependency groups that still install something. Membership here is
#: what makes ``missing_package_message(..., extra=...)`` render the
#: ``pip install "memdiver[<extra>]"`` form instead of degrading to the
#: base-reinstall wording -- so a new opt-in extra must be added here, and must
#: NOT be added to :data:`NO_OP_EXTRAS`.
OPTIONAL_EXTRAS = frozenset({"capture", "marimo", "vol", "image", "disasm", "agent", "dev", "docs"})

#: Extra names kept only so already-published commands ("pip install
#: memdiver[api]") keep RESOLVING; their contents moved into the base install,
#: so they now add nothing. A call site naming one of these is really reporting
#: a broken environment (class 2), not a forgotten extra.
NO_OP_EXTRAS = frozenset({"api", "mcp", "pcap", "experiment", "crypto"})

#: The command that repairs a base install whose package went missing.
BASE_INSTALL_HINT = "pip install --force-reinstall memdiver"


def extra_install_hint(extra: str) -> str:
    """Return the install command for *extra* with the package spec in quotes."""
    return f'pip install "memdiver[{extra}]"'


def missing_package_message(package: str, extra: str | None = None) -> str:
    """Return the install hint for a missing Python package.

    If *extra* is empty or names a legacy alias in :data:`NO_OP_EXTRAS`,
    return the base reinstall command. Otherwise, return the command for
    the supplied extra.
    """
    if extra and extra not in NO_OP_EXTRAS:
        return (
            f"{package} is not available. Install the '{extra}' extra with:\n"
            f"    {extra_install_hint(extra)}"
        )
    return (
        f"{package} is missing from your environment. It is part of the base "
        f"install; restore it with:\n    {BASE_INSTALL_HINT}"
    )


#: The OS-level action for each native runtime piece, keyed by the name a call
#: site already knows. Deliberately free of pip commands: pip cannot install a
#: C library, an OS debugger, or a live process to attach to, so a pip hint
#: would send the user down a road that cannot end in a fix.
NATIVE_RUNTIMES: dict[str, str] = {
    "liboqs": (
        "the liboqs C library is not usable. liboqs-python ships bindings only "
        "and is already part of the base install; on first use it downloads "
        "and cmake-builds liboqs into ~/_oqs, so that machine needs cmake, "
        "git and a C compiler (`xcode-select --install` on macOS, "
        "`apt install cmake git build-essential` on Debian/Ubuntu). Prebuild "
        "it using the upstream liboqs build instructions or a compatible "
        "platform package, and point OQS_INSTALL_PATH at the result. Only if the Python package "
        f"itself is gone is `{BASE_INSTALL_HINT}` the fix."
    ),
    "frida": (
        "Frida Tools comes from the optional `capture` extra, not the base "
        "install; once it is installed, attaching needs "
        "a live target this platform lets Frida instrument. Start the target "
        "process first; on macOS also run `DevToolsSecurity -enable` once and "
        "re-run as root, and on Linux allow ptrace "
        "(`sysctl kernel.yama.ptrace_scope=0`)."
    ),
    "lldb": (
        "LLDB comes from the operating system, not from pip: install the Xcode "
        "Command Line Tools with `xcode-select --install` (macOS), or run "
        "`apt install lldb` (Debian/Ubuntu)."
    ),
}

CAPTURE_INSTALL_COMMAND = "python -m pip install 'memdiver[capture]'"
CAPTURE_BACKEND_HINT = (
    f"Install MemSlicer and Frida Tools with `{CAPTURE_INSTALL_COMMAND}` in the "
    "MemDiver environment. Use a separate capture environment if Marimo is installed. "
    "Install Fridump separately to use that backend. LLDB is an OS package: "
    "`xcode-select --install` (macOS) or `apt install lldb` (Debian/Ubuntu)."
)


def native_runtime_message(component: str, detail: str = "") -> str:
    """Return the installation hint for an unusable native component.

    If *detail* is supplied, put it before the component's hint. For an
    unknown component, refer to the operating system package manager.
    """
    action = NATIVE_RUNTIMES.get(
        component,
        f"{component} is a native runtime component and must be installed "
        f"through your operating system's package manager.",
    )
    return f"{detail}: {action}" if detail else action
