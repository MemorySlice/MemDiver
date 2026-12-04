"""Decrypt captured SSH sessions with the session keys ``memdiver.ssh.SSHKeys`` exports.

OpenSSH and Dropbear wipe the shared secret K after the key exchange, so
Wireshark's key log cannot decrypt their sessions. The derived session keys
stay in memory. This package applies them to a packet capture.

* ``decrypt`` writes a plaintext listing (``memdiver ssh decrypt-pcap``).
* ``keyfile`` builds the key file of the Lua dissector (``memdiver ssh keyfile``).
* ``ssh_session_keys.lua`` is the Wireshark/tshark post-dissector.
  ``lua_path()`` (``memdiver ssh lua-path``) gives its installed path.

The modules: ``wire`` (byte helpers, constants), ``pcap`` (pcap reading, TCP
reassembly), ``transport`` (identification, KEXINIT negotiation), ``keys``
(exported key material), ``openers`` (packet openers), ``iv_recovery``
(known-plaintext AES-CTR IV), ``matching`` (key to direction), ``session``
(one connection end to end), ``messages`` (message decoding), ``listing``
(listing and summary text), ``io`` (0600 output files). The command line
surface (arguments, console output, the script entry points) is in
``memdiver.cli`` (``cli/ssh.py`` and ``cli/_ssh_*.py``). See
``tools/ssh/README.md``.
"""

from pathlib import Path

LUA_DISSECTOR = "ssh_session_keys.lua"


def lua_path() -> Path:
    """The absolute path of the packaged Wireshark Lua dissector."""
    return Path(__file__).resolve().parent / LUA_DISSECTOR
