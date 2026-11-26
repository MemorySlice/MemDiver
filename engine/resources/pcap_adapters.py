"""Explicit offline capture verification and protocol adapter registration.

One :class:`CaptureAdapter` per protocol (:data:`ADAPTERS`): :func:`verify_capture`,
:func:`inspect_capture` and protocol detection (``protocol_detect``) all read it, so a
protocol is one :func:`register_capture_adapter` entry. Where a protocol leaves the generic
path (native frames for its native key type, else TShark) it says so in its
:class:`VerifyHooks` / :class:`InspectHooks`, never in a ``protocol == ...`` branch here.
"""

from __future__ import annotations

import base64
import ipaddress
import os
import re
import shutil
import struct
import subprocess  # nosec B404 -- runs only the resolved tshark binary, argv list, no shell
from functools import cached_property
from itertools import islice
from dataclasses import dataclass, field
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from typing import Callable

from memdiver.engine.resources.challenge import DecryptionChallenge
from memdiver.engine.resources.oracle import ResourceOracle

UNAVAILABLE = "verification_unavailable"
NO_MATCH = "no_match"


@dataclass(frozen=True)
class CaptureResult:
    status: str
    adapter: str
    frame: int | None = None
    evidence: str | None = None
    reason: str | None = None


class CaptureUnavailable(Exception):
    """Capture, metadata or tool prerequisites were not met."""


@dataclass(frozen=True)
class TsharkRule:
    preference: str
    key_line: Callable[[bytes, str, dict], str]
    protected: str
    evidence: str
    evidence_type: str


@dataclass(frozen=True)
class CaptureRequest:
    """One explicit verification request, as :func:`verify_capture` received it."""

    path: Path
    protocol: str
    key_type: str
    candidate: bytes
    frames: set[int] | None
    metadata: dict
    decode_as: str
    use_tshark: bool


@dataclass(frozen=True)
class VerifyHooks:
    """Where one protocol's verification leaves the generic path; every hook is optional."""

    #: The whole verification by MemDiver's own session parser, before out-of-tree oracles
    #: load (TLS).
    sessions: Callable[[CaptureRequest], CaptureResult] | None = None
    #: A native check tried before TShark; ``None`` falls through to TShark (DTLS 1.2).
    before_tshark: Callable[[CaptureRequest], CaptureResult | None] | None = None
    #: A display filter narrowing the protected frames to the candidate's (QUIC: one
    #: direction of one connection).
    tshark_scope: Callable[[Tshark, CaptureRequest, str], str] | None = None
    #: Key-log lines for ``metadata["auxiliary_keys"]`` (WireGuard); ``None`` refuses them.
    auxiliary_keys: Callable[[CaptureAdapter, str, dict, dict], str] | None = None
    #: Key-log lines TShark needs beside the candidate's and never scores (QUIC).
    companion_keys: Callable[[CaptureRequest], str] | None = None


@dataclass(frozen=True)
class InspectHooks:
    """What one protocol adds to the capture inventory; every hook is optional."""

    #: Protected-frame filters beyond the TShark rules' own ``protected`` filters.
    protected: tuple[str, ...] = ()
    #: Prerequisites no capture carries, so every session lacks them (OpenVPN).
    missing: tuple[str, ...] = ()
    #: Sessions found natively when TShark is unavailable, for an inventory naming this
    #: protocol or none (DTLS).
    fallback: Callable[[CaptureAdapter, Path, str], list[dict]] | None = None


@dataclass(frozen=True)
class CaptureAdapter:
    """One protocol: verification, inventory and detection all read this entry."""

    protocol: str
    dissector: str
    versions: tuple[str, ...]
    prerequisites: tuple[str, ...]
    tshark: dict[str, TsharkRule]
    native: Callable[[bytes, dict], DecryptionChallenge | None] | None = None
    native_key_type: str | None = None
    session_identifier: tuple[str, str, str] | None = None
    verify: VerifyHooks = field(default_factory=VerifyHooks)
    inspect: InspectHooks = field(default_factory=InspectHooks)
    #: Protocol detection's one-line report of a capture carrying it (``{n}``: the count).
    detection: str = ""

    @property
    def resource_type(self) -> str:
        """The ``resource_type`` a verification resource for this protocol registers under."""
        return f"{self.protocol}-pcap"


ADAPTERS: dict[str, CaptureAdapter] = {}


def register_capture_adapter(adapter: CaptureAdapter) -> None:
    if adapter.protocol in ADAPTERS:
        raise ValueError(f"capture adapter already registered: {adapter.protocol}")
    ADAPTERS[adapter.protocol] = adapter


class Tshark:
    """Run a bounded, offline TShark invocation without inheriting preferences."""

    def __init__(self, root: Path) -> None:
        self.root = root
        executable = shutil.which("tshark")
        if not executable:
            raise CaptureUnavailable("TShark is not installed")
        self.executable = str(Path(executable).resolve())
        self.env = {
            "PATH": os.defpath,
            "HOME": str(root),
            "XDG_CONFIG_HOME": str(root),
            "XDG_DATA_HOME": str(root),
            "WIRESHARK_CONFIG_DIR": str(root),
            "WIRESHARK_PLUGIN_DIR": str(root),
            "LC_ALL": "C",
        }

    def run(self, args: list[str]) -> str:
        limit = 8 * 1024 * 1024
        output = bytearray()
        try:
            with subprocess.Popen(  # nosec B603 -- absolute resolved tshark, fixed argv, scrubbed env, no shell
                [self.executable, "-n", *args], env=self.env,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, cwd=self.root,
            ) as process:
                def drain() -> None:
                    stdout = process.stdout
                    if stdout is None:  # stdout=PIPE always opens one; nothing to drain otherwise
                        return
                    while chunk := stdout.read(65536):
                        output.extend(chunk)
                        if len(output) > limit:
                            process.kill()
                            break

                reader = Thread(target=drain)
                reader.start()
                try:
                    code = process.wait(timeout=15)
                except subprocess.TimeoutExpired as exc:
                    process.kill()
                    raise CaptureUnavailable("TShark exceeded its time limit") from exc
                finally:
                    reader.join()
                if len(output) > limit:
                    raise CaptureUnavailable("TShark exceeded its output limit")
                if code:
                    raise CaptureUnavailable("TShark could not process the capture or requested dissector options")
        except OSError as exc:
            raise CaptureUnavailable("TShark could not be started") from exc
        return output.decode("utf-8", errors="replace")

    def fields(
        self, path: Path, fields: tuple[str, ...], display: str = "", decode_as: str = "",
    ) -> list[list[str]]:
        args = ["-r", str(path.resolve()), "-T", "fields"]
        if decode_as:
            args.extend(["-d", decode_as])
        if display:
            args.extend(["-Y", display])
        for name in fields:
            args.extend(["-e", name])
        return [line.split("\t") for line in self.run(args).splitlines()]

    @cached_property
    def preferences(self) -> set[str]:
        return set(re.findall(r"^#?([a-zA-Z0-9_.]+):", self.run(["-G", "defaultprefs"]), re.M))

    def supports(self, preference: str) -> bool:
        return preference in self.preferences


def _identifier(metadata: dict, name: str, size: int) -> str:
    value = metadata.get(name)
    if not isinstance(value, str) or not re.fullmatch(rf"[a-fA-F0-9]{{{size * 2}}}", value):
        raise CaptureUnavailable(f"session metadata requires {name} ({size} bytes in hex)")
    return value.lower()


def _optional_client_random(metadata: dict) -> bytes | None:
    """The session's ``client_random`` when the metadata names one (validated), else None."""
    if not metadata.get("client_random"):
        return None
    return bytes.fromhex(_identifier(metadata, "client_random", 32))


def _tls_line(key: bytes, label: str, metadata: dict) -> str:
    random = _identifier(metadata, "client_random", 32)
    permitted = (48,) if label == "CLIENT_RANDOM" else (32, 48)
    if len(key) not in permitted:
        raise ValueError("invalid candidate length")
    return f"{label} {random} {key.hex()}"


def _ssh_line(key: bytes, label: str, metadata: dict) -> str:
    cookie = _identifier(metadata, "cookie", 16)
    return f"{cookie} {label} {key.hex()}"


def _wg_line(key: bytes, label: str, metadata: dict) -> str:
    if len(key) != 32:
        raise ValueError("invalid candidate length")
    return f"{label} = {base64.b64encode(key).decode('ascii')}"


def _wireguard(payload: bytes, metadata: dict) -> DecryptionChallenge | None:
    if len(payload) < 32 or payload[:4] != b"\x04\0\0\0":
        return None
    return DecryptionChallenge(
        "CHACHA20-POLY1305", payload[16:-16], tag=payload[-16:],
        nonce=b"\0" * 4 + payload[8:16],
    )


def _openvpn(payload: bytes, metadata: dict) -> DecryptionChallenge | None:
    cipher = metadata.get("cipher")
    if cipher not in ("AES-128-GCM", "AES-256-GCM"):
        raise CaptureUnavailable("OpenVPN requires an AES-128-GCM or AES-256-GCM data cipher")
    framing = metadata.get("framing")
    if framing not in ("udp-data-v1", "udp-data-v2"):
        raise CaptureUnavailable("OpenVPN requires legacy UDP P_DATA_V1 or P_DATA_V2 framing")
    implicit_iv = bytes.fromhex(_identifier(metadata, "implicit_iv", 8))
    opcode, header = (6, 1) if framing == "udp-data-v1" else (9, 4)
    if not payload or payload[0] >> 3 != opcode or len(payload) < header + 20:
        return None
    tag_start = header + 4
    return DecryptionChallenge(
        cipher, payload[tag_start + 16:], aad=payload[1 if header == 1 else 0:tag_start],
        tag=payload[tag_start:tag_start + 16],
        nonce=payload[header:tag_start] + implicit_iv,
    )


# --------------------------------------------------------------------------- protocol hooks


def _verify_tls_sessions(request: CaptureRequest) -> CaptureResult:
    """TLS: the parsed sessions' records, natively; never TShark, never selected frames."""
    from memdiver.engine.resources.tls_pcap import PcapParseError, TlsPcapResource

    if request.decode_as or request.frames:
        raise CaptureUnavailable("native TLS verification uses parsed sessions")
    try:
        random = _optional_client_random(request.metadata)
        oracle = ResourceOracle(TlsPcapResource(request.path, client_random=random))
    except PcapParseError as exc:
        raise CaptureUnavailable("capture has no eligible TLS records or is unreadable") from exc
    if not len(oracle):
        raise CaptureUnavailable("no eligible TLS records")
    if oracle.verify(request.candidate):
        return CaptureResult("key_verified", request.protocol, evidence="native_tls_record")
    return CaptureResult(NO_MATCH, request.protocol)


def _verify_dtls_client_random(request: CaptureRequest) -> CaptureResult | None:
    """DTLS 1.2: a ``CLIENT_RANDOM`` master secret against a native record (unless
    ``use_tshark``); None when there is no supported record, so TShark decides."""
    if request.key_type != "CLIENT_RANDOM" or request.use_tshark:
        return None
    from memdiver.engine.resources.dtls_pcap import DtlsPcapResource

    random = _optional_client_random(request.metadata)
    try:
        oracle = ResourceOracle(DtlsPcapResource(request.path, random, request.frames, request.decode_as))
    except ValueError as exc:
        raise CaptureUnavailable(str(exc)) from exc
    if not len(oracle):
        return None
    record = oracle.matching_tls12_record(request.candidate)
    if record:
        return CaptureResult("key_verified", request.protocol, record.frame, "aead_tag")
    return CaptureResult(NO_MATCH, request.protocol)


def _quic_scope(tshark: Tshark, request: CaptureRequest, decode: str) -> str:
    """QUIC: the frames of the selected ClientHello's connection in the key's direction."""
    random = _identifier(request.metadata, "client_random", 32)
    fields = ("udp.stream", "udp.srcport", "ip.src", "ipv6.src")
    hello = f"quic && tls.handshake.type == 1 && tls.handshake.random == {':'.join(random[i:i+2] for i in range(0, 64, 2))}"
    rows = {tuple(row) for row in tshark.fields(request.path, fields, hello, decode)}
    if len(rows) != 1:
        raise CaptureUnavailable("QUIC requires an unambiguous ClientHello for the selected client_random")
    stream, port, ipv4, ipv6 = rows.pop()
    try:
        address = ipaddress.ip_address(ipv4 or ipv6)
        endpoint = f"ip{'' if address.version == 4 else 'v6'}.src == {address} && udp.srcport == {int(port)}"
        stream_filter = f"udp.stream == {int(stream)}"
    except ValueError as exc:
        raise CaptureUnavailable("could not identify the QUIC client endpoint") from exc
    direction = f"({endpoint})" if request.key_type.startswith("CLIENT") else f"!({endpoint})"
    return f"{stream_filter} && {direction}"


def _quic_companion_keys(request: CaptureRequest) -> str:
    """TShark initializes both 1-RTT directions together: a placeholder for the opposite
    direction, never scored."""
    opposite = "SERVER" if request.key_type.startswith("CLIENT") else "CLIENT"
    return _tls_line(bytes(len(request.candidate)), f"{opposite}_TRAFFIC_SECRET_0", request.metadata) + "\n"


def _wireguard_auxiliary_lines(
    adapter: CaptureAdapter, candidate_type: str, auxiliary: dict, metadata: dict,
) -> str:
    """WireGuard: up to 16 keys per supported type other than the candidate's."""
    lines = []
    for label, encoded in auxiliary.items():
        if label not in adapter.tshark or label == candidate_type:
            raise CaptureUnavailable("auxiliary WireGuard key types must be supported and distinct from the candidate type")
        values = encoded if isinstance(encoded, list) else [encoded]
        if len(values) > 16:
            raise CaptureUnavailable("too many auxiliary WireGuard keys")
        for value in values:
            key = bytes.fromhex(_identifier({label: value}, label, 32))
            lines.append(_wg_line(key, label, metadata) + "\n")
    return "".join(lines)


def _dtls_inventory(adapter: CaptureAdapter, path: Path, decode_as: str) -> list[dict]:
    """DTLS sessions by ``client_random`` from the native parser (no TShark)."""
    from memdiver.engine.resources.dtls_pcap import DtlsPcapResource

    sessions: dict[str, set[int]] = {}
    try:
        for record in DtlsPcapResource(path, decode_as=decode_as).challenges():
            if record.frame is not None and record.derivation and record.derivation.client_random:
                random = record.derivation.client_random.hex()
                sessions.setdefault(random, set()).add(record.frame)
    except ValueError:
        pass
    return [{
        "protocol": adapter.protocol, "stream": random,
        "protected_frames": sorted(frames)[:256],
        "protected_frame_count": len(frames),
        "missing_prerequisites": [],
        "unsupported_key_types": [key for key in adapter.tshark if key != "CLIENT_RANDOM"],
        "session_identifiers": {"client_random": [random]},
    } for random, frames in sessions.items()]


# --------------------------------------------------------------------------- the protocol table


register_capture_adapter(CaptureAdapter(
    "tls", "tls", ("1.2", "1.3"), ("handshake and authenticated records",), {},
    native_key_type="master_or_traffic_secret",
    session_identifier=("client_random", "tls.handshake.random", "tls.handshake.type == 1"),
    verify=VerifyHooks(sessions=_verify_tls_sessions),
    inspect=InspectHooks(protected=("tls.record.content_type == 23 || tls.record.opaque_type == 23",)),
    detection="TLS record layer on {n} connection(s)",
))
register_capture_adapter(CaptureAdapter(
    "dtls", "dtls", ("1.2", "1.3"),
    ("handshake and protected records", "client_random"),
    {
        label: TsharkRule(
            "tls.keylog_file", _tls_line,
            "dtls.record.epoch > 0" if label == "CLIENT_RANDOM" else "dtls.unified_header.epoch_bits",
            "dtls.handshake.verify_data" if label == "CLIENT_RANDOM" else "dtls.record.sequence_suffix_dec",
            "protected_dtls_record",
        )
        for label in ("CLIENT_RANDOM", "CLIENT_HANDSHAKE_TRAFFIC_SECRET", "SERVER_HANDSHAKE_TRAFFIC_SECRET",
                      "CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0")
    },
    session_identifier=("client_random", "dtls.handshake.random", "dtls.handshake.type == 1"),
    verify=VerifyHooks(before_tshark=_verify_dtls_client_random),
    inspect=InspectHooks(fallback=_dtls_inventory),
    detection="DTLS record layer on {n} UDP association(s)",
))
register_capture_adapter(CaptureAdapter(
    "quic", "quic", ("v1", "v2"),
    ("handshake and protected packets", "client_random"),
    {
        label: TsharkRule(
            "tls.keylog_file", _tls_line,
            "quic && !quic.long.packet_type && !quic.long.packet_type_v2 && quic.header_form == 0",
            "quic.frame_type && !quic.decryption_failed", "protected_quic_frame",
        )
        for label in ("CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0")
    },
    session_identifier=("client_random", "tls.handshake.random", "tls.handshake.type == 1"),
    verify=VerifyHooks(tshark_scope=_quic_scope, companion_keys=_quic_companion_keys),
    detection="QUIC long-header packets on {n} UDP association(s)",
))
register_capture_adapter(CaptureAdapter(
    "ssh", "ssh", ("2",), ("key exchange and authenticated encrypted packets", "cookie"),
    {
        label: TsharkRule(
            "ssh.keylog_file", _ssh_line, "ssh.mac || ssh.encrypted_packet",
            "ssh.mac.status == 1", "ssh_valid_mac",
        )
        for label in ("SHARED_SECRET", "PRIVATE_KEY")
    },
    session_identifier=("cookie", "ssh.cookie", "ssh.cookie"),
    detection="SSH transport banner on {n} connection(s)",
))
register_capture_adapter(CaptureAdapter(
    "wireguard", "wg", ("1",),
    ("transport datagram for raw keys or handshake with sufficient key material for key logs",),
    {
        label: TsharkRule(
            "wg.keylog_file", _wg_line, "wg.type == 2 || wg.type == 4",
            "wg.handshake_ok == 1 || wg.keepalive", "wireguard_authenticated_data",
        )
        for label in ("LOCAL_STATIC_PRIVATE_KEY", "REMOTE_STATIC_PUBLIC_KEY",
                      "LOCAL_EPHEMERAL_PRIVATE_KEY", "PRESHARED_KEY")
    },
    _wireguard, "transport_key",
    verify=VerifyHooks(auxiliary_keys=_wireguard_auxiliary_lines),
    inspect=InspectHooks(protected=("wg.type == 4",)),
    detection="WireGuard transport on {n} UDP association(s)",
))
register_capture_adapter(CaptureAdapter(
    "openvpn", "openvpn", ("legacy AEAD data channel",),
    ("selected UDP data frames", "cipher", "framing", "implicit_iv"),
    {}, _openvpn, "data_key",
    inspect=InspectHooks(protected=("udp && (openvpn.opcode == 6 || openvpn.opcode == 9)",),
                         missing=("cipher", "framing", "implicit_iv")),
    detection="OpenVPN on {n} association(s)",
))


# --------------------------------------------------------------------------- shared machinery


def _auxiliary_lines(adapter: CaptureAdapter, candidate_type: str, metadata: dict) -> str:
    """Key-log lines for ``metadata["auxiliary_keys"]``; only an adapter with the hook takes any."""
    auxiliary = metadata.get("auxiliary_keys", {})
    if not auxiliary:
        return ""
    if adapter.verify.auxiliary_keys is None or not isinstance(auxiliary, dict):
        raise CaptureUnavailable("auxiliary keys are supported only for WireGuard")
    return adapter.verify.auxiliary_keys(adapter, candidate_type, auxiliary, metadata)


def _decode_argument(adapter: CaptureAdapter, decode_as: str) -> str:
    if not decode_as:
        return ""
    match = re.fullmatch(r"(tcp|udp)\.port==([0-9]{1,5})", decode_as)
    if not match or not 1 <= int(match[2]) <= 65535:
        raise CaptureUnavailable("Decode As expects tcp.port==PORT or udp.port==PORT")
    return f"{decode_as},{adapter.dissector}"


def _udp_packets(path: Path):
    import dpkt

    from memdiver.engine.resources.protocol_detect import _extract_udp
    from memdiver.engine.resources.tls_pcap import _open_reader

    try:
        with path.open("rb") as handle:
            reader = _open_reader(handle)
            for frame, (_, raw) in enumerate(reader, 1):
                entry = _extract_udp(reader.datalink(), raw, require_complete=True)
                if entry is not None:
                    yield frame, entry[1]
    except (OSError, ValueError, dpkt.Error, struct.error, StopIteration) as exc:
        raise CaptureUnavailable("capture is unreadable or truncated") from exc


class NativeCaptureResource:
    def __init__(self, adapter: CaptureAdapter, path: Path, frames: set[int], metadata: dict) -> None:
        self.protocol = adapter.protocol
        self.records: dict[int, DecryptionChallenge] = {}
        if adapter.native is None:
            raise CaptureUnavailable(f"{adapter.protocol} has no native frame verifier")
        if not frames:
            raise CaptureUnavailable("native verification requires selected UDP frames")
        for frame, payload in _udp_packets(path):
            if frame in frames:
                challenge = adapter.native(payload, metadata)
                if challenge is not None:
                    self.records[frame] = challenge
        if not self.records:
            raise CaptureUnavailable("no complete selected UDP frames with supported framing")

    def challenges(self):
        return iter(self.records.values())


def native_capture_resource(protocol: str, config: dict) -> NativeCaptureResource:
    adapter = ADAPTERS[protocol]
    try:
        return NativeCaptureResource(
            adapter, Path(config["pcap"]).resolve(), set(config.get("frames", ())),
            config.get("metadata", {}),
        )
    except CaptureUnavailable as exc:
        raise ValueError(str(exc)) from exc


# --------------------------------------------------------------------------- verification


def verify_capture(
    path: Path, protocol: str, key_type: str, candidate: bytes, *,
    frames: set[int] | None = None, metadata: dict | None = None, decode_as: str = "",
    resource_type: str = "", use_tshark: bool = False,
) -> CaptureResult:
    """Check an explicitly supplied candidate using a capture adapter.

    Return the verification status and any available frame evidence.
    Report an unavailable capture or unsupported input with a reason.
    """
    request = CaptureRequest(path.resolve(), protocol, key_type, candidate, frames,
                             metadata or {}, decode_as, use_tshark)
    try:
        if not request.path.is_file():
            raise CaptureUnavailable("capture not found")
        if resource_type:
            return _verify_custom_resource(request, resource_type)
        return _verify_with_adapter(request)
    except OSError:
        return CaptureResult(UNAVAILABLE, protocol, reason="capture or temporary key file is inaccessible")
    except CaptureUnavailable as exc:
        return CaptureResult(UNAVAILABLE, protocol, reason=str(exc))


def _verify_custom_resource(request: CaptureRequest, resource_type: str) -> CaptureResult:
    """An installed resource factory over the selected frames; a boolean verdict only."""
    from memdiver.engine.resources.builtin_oracle import build_oracle

    if not request.frames:
        raise CaptureUnavailable("custom resource verification requires selected frames")
    try:
        oracle = build_oracle({
            "resource_type": resource_type, "pcap": str(request.path),
            "frames": sorted(request.frames), "metadata": request.metadata,
            "max_challenges": len(request.frames),
        })
        if isinstance(oracle, ResourceOracle) and not len(oracle):
            raise CaptureUnavailable("custom resource returned no challenges")
        verified = oracle.verify(request.candidate) is True
    except CaptureUnavailable:
        raise
    except Exception as exc:
        raise CaptureUnavailable("custom resource could not verify the selected frames") from exc
    return CaptureResult(
        "key_verified" if verified else NO_MATCH, resource_type,
        evidence="custom_resource" if verified else None,
    )


def _verify_with_adapter(request: CaptureRequest) -> CaptureResult:
    """The protocol's adapter: its session parser, else native frames for its native key
    type, else its native check, else TShark. Out-of-tree adapters load first, except for a
    built-in protocol whose sessions MemDiver parses itself."""
    from memdiver.engine.resources.builtin_oracle import registered_resource_types

    adapter = ADAPTERS.get(request.protocol)
    if adapter is None or adapter.verify.sessions is None:
        registered_resource_types()
        adapter = ADAPTERS.get(request.protocol)
    if adapter is None:
        raise CaptureUnavailable("no registered capture adapter")
    if adapter.verify.sessions is not None:
        return adapter.verify.sessions(request)
    if request.key_type == adapter.native_key_type:
        return _verify_native_frames(adapter, request)
    if adapter.verify.before_tshark is not None:
        result = adapter.verify.before_tshark(request)
        if result is not None:
            return result
    return _verify_with_tshark(adapter, request)


def _verify_native_frames(adapter: CaptureAdapter, request: CaptureRequest) -> CaptureResult:
    """The first selected frame whose AEAD tag the candidate authenticates."""
    resource = NativeCaptureResource(adapter, request.path, request.frames or set(), request.metadata)
    oracle = ResourceOracle(resource)
    frame = next(
        (frame for frame, record in resource.records.items() if oracle._verify_raw(request.candidate, record)),
        None,
    )
    if frame is not None:
        return CaptureResult("key_verified", request.protocol, frame, "aead_tag")
    return CaptureResult(NO_MATCH, request.protocol)


def _verify_with_tshark(adapter: CaptureAdapter, request: CaptureRequest) -> CaptureResult:
    """A key-log line for the candidate: a frame TShark decrypts with it but not without."""
    rule = adapter.tshark.get(request.key_type)
    if rule is None:
        raise CaptureUnavailable("candidate key type is unsupported by this adapter")
    if not request.candidate or len(request.candidate) > 16384:
        return CaptureResult(NO_MATCH, request.protocol)
    try:
        line = rule.key_line(request.candidate, request.key_type, request.metadata)
    except ValueError:
        return CaptureResult(NO_MATCH, request.protocol)
    decode = _decode_argument(adapter, request.decode_as)
    with TemporaryDirectory(prefix="memdiver-tshark-") as directory:
        tshark = Tshark(Path(directory))
        if not tshark.supports(rule.preference):
            raise CaptureUnavailable("installed TShark does not expose the required key input")
        gained = _decryption_gained(tshark, adapter, rule, request, line, decode)
    if gained:
        return CaptureResult("decryption_observed", request.protocol, min(gained), rule.evidence_type)
    return CaptureResult(NO_MATCH, request.protocol)


def _decryption_gained(
    tshark: Tshark, adapter: CaptureAdapter, rule: TsharkRule, request: CaptureRequest,
    line: str, decode: str,
) -> set[int]:
    """Eligible frames showing the evidence with the candidate's line but not without it."""
    path = request.path
    initial_stat = path.stat()
    scope = f"({rule.protected}) && frame.cap_len == frame.len"
    if adapter.verify.tshark_scope is not None:
        scope = f"({scope}) && ({adapter.verify.tshark_scope(tshark, request, decode)})"
    if request.frames:
        selected = " ".join(str(number) for number in sorted(request.frames))
        scope = f"({scope}) && frame.number in {{{selected}}}"
    eligible = {int(row[0]) for row in tshark.fields(path, ("frame.number",), scope, decode)}
    if not eligible:
        raise CaptureUnavailable("no eligible protected frames found")
    evidence_filter = f"({scope}) && ({rule.evidence})"
    keyfile = tshark.root / "candidate.keys"
    keyfile.touch(mode=0o600)
    auxiliary = _auxiliary_lines(adapter, request.key_type, request.metadata)
    if adapter.verify.companion_keys is not None:
        auxiliary += adapter.verify.companion_keys(request)
    keyfile.write_text(auxiliary, encoding="ascii")
    (tshark.root / "preferences").write_text(
        f"{rule.preference}: {keyfile.name}\n", encoding="ascii",
    )
    baseline = {int(row[0]) for row in tshark.fields(path, ("frame.number",), evidence_filter, decode)}
    keyfile.write_text(auxiliary + line + "\n", encoding="ascii")
    observed = {int(row[0]) for row in tshark.fields(path, ("frame.number",), evidence_filter, decode)}
    last_stat = path.stat()
    if (
        initial_stat.st_ino, initial_stat.st_size, initial_stat.st_mtime_ns,
    ) != (last_stat.st_ino, last_stat.st_size, last_stat.st_mtime_ns):
        raise CaptureUnavailable("capture changed during verification")
    if gained := (observed & eligible) - baseline:
        return gained
    if eligible <= baseline:
        raise CaptureUnavailable("eligible frames already show decryption without the candidate")
    return set()


# --------------------------------------------------------------------------- inventory


def inspect_capture(path: Path, protocol: str = "", decode_as: str = "") -> dict:
    """Inventory dissections and protected frame prerequisites for explicit jobs."""
    from memdiver.engine.resources.builtin_oracle import registered_resource_types

    registered_resource_types()
    result: dict = {
        "protocols": [],
        "sessions": [],
        "sessions_truncated": False,
        "adapters": [_adapter_summary(adapter) for adapter in ADAPTERS.values()],
    }
    try:
        adapter = ADAPTERS.get(protocol)
        if protocol and adapter is None:
            raise CaptureUnavailable("no registered capture adapter")
        if decode_as and adapter is None:
            raise CaptureUnavailable("choose a protocol to use Decode As")
        decode = _decode_argument(adapter, decode_as) if adapter else ""
        with TemporaryDirectory(prefix="memdiver-tshark-") as directory:
            tshark = Tshark(Path(directory))
            rows = tshark.fields(path.resolve(), ("frame.protocols",), decode_as=decode)
            result["protocols"] = sorted({
                name for row in rows for name in row[0].split(":") if name
            })
            for current in ADAPTERS.values():
                if protocol and current.protocol != protocol:
                    continue
                if current.dissector not in result["protocols"]:
                    continue
                _inventory_sessions(tshark, path, current, decode, result)
    except CaptureUnavailable as exc:
        result["reason"] = str(exc)
        _native_inventory(path, protocol, decode_as, result)
    return result


def _adapter_summary(adapter: CaptureAdapter) -> dict:
    return {
        "protocol": adapter.protocol,
        "versions": adapter.versions,
        "key_types": [*adapter.tshark, *([adapter.native_key_type] if adapter.native_key_type else [])],
        "prerequisites": adapter.prerequisites,
    }


def _inventory_sessions(tshark: Tshark, path: Path, current: CaptureAdapter, decode: str, result: dict) -> None:
    """One session per stream of *current*'s dissector, with its protected frames."""
    rules = list(current.tshark.values())
    filters = {rule.protected for rule in rules} | set(current.inspect.protected)
    protected = " || ".join(f"({item})" for item in sorted(filters))
    fields = ("frame.number", "tcp.stream", "udp.stream")
    streams: dict[str, list[int]] = {}
    for frame, tcp, udp in tshark.fields(path.resolve(), fields, current.dissector, decode):
        stream = f"tcp:{tcp}" if tcp else f"udp:{udp}"
        streams.setdefault(stream, [])
    display = f"({current.dissector}) && ({protected}) && frame.cap_len == frame.len"
    for frame, tcp, udp in tshark.fields(path.resolve(), fields, display, decode):
        stream = f"tcp:{tcp}" if tcp else f"udp:{udp}"
        streams.setdefault(stream, []).append(int(frame))
    unsupported = {
        rule.preference for rule in rules if not tshark.supports(rule.preference)
    }
    missing_tool = [
        key_type for key_type, rule in current.tshark.items()
        if rule.preference in unsupported
    ]
    identifiers = _session_identifiers(tshark, path, current, decode)
    result["sessions_truncated"] |= len(streams) > 256
    for stream, frames in islice(streams.items(), 256):
        missing = [] if frames else ["protected frames"]
        session_identifiers = {}
        if current.session_identifier:
            name = current.session_identifier[0]
            values = sorted(identifiers.get(stream, set()) - {""})
            session_identifiers[name] = values
            if not values:
                missing.append(f"handshake with {name}")
        missing.extend(current.inspect.missing)
        result["sessions"].append({
            "protocol": current.protocol,
            "stream": stream,
            "protected_frames": frames[:256],
            "protected_frame_count": len(frames),
            "missing_prerequisites": missing,
            "session_identifiers": session_identifiers,
            "unsupported_key_types": missing_tool,
        })


def _session_identifiers(tshark: Tshark, path: Path, current: CaptureAdapter, decode: str) -> dict[str, set[str]]:
    """Per stream, the values of *current*'s session identifier field (none without one)."""
    identifiers: dict[str, set[str]] = {}
    if not current.session_identifier:
        return identifiers
    _name, field_name, condition = current.session_identifier
    display = f"({current.dissector}) && ({condition})"
    for tcp, udp, value in tshark.fields(path, ("tcp.stream", "udp.stream", field_name), display, decode):
        stream = f"tcp:{tcp}" if tcp else f"udp:{udp}"
        identifiers.setdefault(stream, set()).update(value.replace(":", "").split(","))
    return identifiers


def _native_inventory(path: Path, protocol: str, decode_as: str, result: dict) -> None:
    """Without TShark: the sessions of every adapter with a native inventory that the
    request names (or every one, when it names none)."""
    for adapter in ADAPTERS.values():
        if adapter.inspect.fallback is None or protocol not in ("", adapter.protocol):
            continue
        sessions = adapter.inspect.fallback(adapter, path, decode_as)
        if sessions and adapter.protocol not in result["protocols"]:
            result["protocols"].append(adapter.protocol)
        result["sessions"].extend(sessions)
