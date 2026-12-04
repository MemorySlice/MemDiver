"""Decrypt captured traffic with the keys that MemDiver recovers from memory.

Each subpackage handles one protocol. ``ssh_decrypt`` applies the SSH
session keys of ``memdiver.ssh.SSHKeys`` to a packet capture. ``wireguard``
applies the WireGuard transport keys of ``linux.wireguard`` and
``memdiver.wireguard_go`` to a wire capture. The command
line surface of each subpackage is in ``memdiver.cli``.
"""
