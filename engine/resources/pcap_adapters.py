"""Explicit offline capture verification and protocol adapter registration."""

from __future__ import annotations

import base64
import ipaddress
import os
import re
import shutil
import struct
import subprocess
from functools import cached_property
from itertools import islice
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from typing import Callable

import dpkt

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
class CaptureAdapter:
    protocol: str
    dissector: str
    versions: tuple[str, ...]
    prerequisites: tuple[str, ...]
    tshark: dict[str, TsharkRule]
    native: Callable[[bytes, dict], DecryptionChallenge | None] | None = None
    native_key_type: str | None = None
    session_identifier: tuple[str, str, str] | None = None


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
            with subprocess.Popen(
                [self.executable, "-n", *args], env=self.env,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, cwd=self.root,
            ) as process:
                def drain() -> None:
                    assert process.stdout is not None
                    while chunk := process.stdout.read(65536):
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
        for field in fields:
            args.extend(["-e", field])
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


register_capture_adapter(CaptureAdapter(
    "tls", "tls", ("1.2", "1.3"), ("handshake and authenticated records",), {},
    native_key_type="master_or_traffic_secret",
    session_identifier=("client_random", "tls.handshake.random", "tls.handshake.type == 1"),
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
))
register_capture_adapter(CaptureAdapter(
    "openvpn", "openvpn", ("legacy AEAD data channel",),
    ("selected UDP data frames", "cipher", "framing", "implicit_iv"),
    {}, _openvpn, "data_key",
))


def _quic_scope(tshark: Tshark, path: Path, decode: str, key_type: str, metadata: dict) -> str:
    random = _identifier(metadata, "client_random", 32)
    fields = ("udp.stream", "udp.srcport", "ip.src", "ipv6.src")
    hello = f"quic && tls.handshake.type == 1 && tls.handshake.random == {':'.join(random[i:i+2] for i in range(0, 64, 2))}"
    rows = {tuple(row) for row in tshark.fields(path, fields, hello, decode)}
    if len(rows) != 1:
        raise CaptureUnavailable("QUIC requires an unambiguous ClientHello for the selected client_random")
    stream, port, ipv4, ipv6 = rows.pop()
    try:
        address = ipaddress.ip_address(ipv4 or ipv6)
        endpoint = f"ip{'' if address.version == 4 else 'v6'}.src == {address} && udp.srcport == {int(port)}"
        stream_filter = f"udp.stream == {int(stream)}"
    except ValueError as exc:
        raise CaptureUnavailable("could not identify the QUIC client endpoint") from exc
    direction = f"({endpoint})" if key_type.startswith("CLIENT") else f"!({endpoint})"
    return f"{stream_filter} && {direction}"


def _auxiliary_wireguard_lines(adapter: CaptureAdapter, candidate_type: str, metadata: dict) -> str:
    auxiliary = metadata.get("auxiliary_keys", {})
    if not auxiliary:
        return ""
    if adapter.protocol != "wireguard" or not isinstance(auxiliary, dict):
        raise CaptureUnavailable("auxiliary keys are supported only for WireGuard")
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


def _decode_argument(adapter: CaptureAdapter, decode_as: str) -> str:
    if not decode_as:
        return ""
    match = re.fullmatch(r"(tcp|udp)\.port==([0-9]{1,5})", decode_as)
    if not match or not 1 <= int(match[2]) <= 65535:
        raise CaptureUnavailable("Decode As expects tcp.port==PORT or udp.port==PORT")
    return f"{decode_as},{adapter.dissector}"


def _udp_packets(path: Path):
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
        assert adapter.native is not None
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


def verify_capture(
    path: Path, protocol: str, key_type: str, candidate: bytes, *,
    frames: set[int] | None = None, metadata: dict | None = None, decode_as: str = "",
    resource_type: str = "", use_tshark: bool = False,
) -> CaptureResult:
    """Verify one explicitly selected candidate. Return only frame evidence."""
    from memdiver.engine.resources.builtin_oracle import build_oracle, registered_resource_types
    from memdiver.engine.resources.tls_pcap import PcapParseError, TlsPcapResource

    path = path.resolve()
    metadata = metadata or {}
    try:
        if not path.is_file():
            raise CaptureUnavailable("capture not found")
        if resource_type:
            if not frames:
                raise CaptureUnavailable("custom resource verification requires selected frames")
            try:
                oracle = build_oracle({
                    "resource_type": resource_type, "pcap": str(path),
                    "frames": sorted(frames), "metadata": metadata,
                    "max_challenges": len(frames),
                })
                if isinstance(oracle, ResourceOracle) and not len(oracle):
                    raise CaptureUnavailable("custom resource returned no challenges")
                verified = oracle.verify(candidate) is True
            except CaptureUnavailable:
                raise
            except Exception as exc:
                raise CaptureUnavailable("custom resource could not verify the selected frames") from exc
            return CaptureResult(
                "key_verified" if verified else NO_MATCH, resource_type,
                evidence="custom_resource" if verified else None,
            )
        if protocol == "tls":
            if decode_as or frames:
                raise CaptureUnavailable("native TLS verification uses parsed sessions")
            try:
                random = bytes.fromhex(_identifier(metadata, "client_random", 32)) if metadata.get("client_random") else None
                oracle = ResourceOracle(TlsPcapResource(path, client_random=random))
            except PcapParseError as exc:
                raise CaptureUnavailable("capture has no eligible TLS records or is unreadable") from exc
            if not len(oracle):
                raise CaptureUnavailable("no eligible TLS records")
            if oracle.verify(candidate):
                return CaptureResult("key_verified", protocol, evidence="native_tls_record")
            return CaptureResult(NO_MATCH, protocol)

        registered_resource_types()
        adapter = ADAPTERS.get(protocol)
        if adapter is None:
            raise CaptureUnavailable("no registered capture adapter")
        if key_type == adapter.native_key_type:
            resource = NativeCaptureResource(adapter, path, frames or set(), metadata)
            oracle = ResourceOracle(resource)
            frame = next(
                (frame for frame, record in resource.records.items() if oracle._verify_raw(candidate, record)),
                None,
            )
            if frame is not None:
                return CaptureResult("key_verified", protocol, frame, "aead_tag")
            return CaptureResult(NO_MATCH, protocol)

        if protocol == "dtls" and key_type == "CLIENT_RANDOM" and not use_tshark:
            from memdiver.engine.resources.dtls_pcap import DtlsPcapResource

            random = bytes.fromhex(_identifier(metadata, "client_random", 32)) if metadata.get("client_random") else None
            try:
                oracle = ResourceOracle(DtlsPcapResource(path, random, frames, decode_as))
            except ValueError as exc:
                raise CaptureUnavailable(str(exc)) from exc
            if len(oracle):
                record = oracle.matching_tls12_record(candidate)
                if record:
                    return CaptureResult("key_verified", protocol, record.frame, "aead_tag")
                return CaptureResult(NO_MATCH, protocol)

        rule = adapter.tshark.get(key_type)
        if rule is None:
            raise CaptureUnavailable("candidate key type is unsupported by this adapter")
        if not candidate or len(candidate) > 16384:
            return CaptureResult(NO_MATCH, protocol)
        try:
            line = rule.key_line(candidate, key_type, metadata)
        except ValueError:
            return CaptureResult(NO_MATCH, protocol)
        decode = _decode_argument(adapter, decode_as)
        with TemporaryDirectory(prefix="memdiver-tshark-") as directory:
            tshark = Tshark(Path(directory))
            if not tshark.supports(rule.preference):
                raise CaptureUnavailable("installed TShark does not expose the required key input")
            initial_stat = path.stat()
            scope = f"({rule.protected}) && frame.cap_len == frame.len"
            if protocol == "quic":
                scope = f"({scope}) && ({_quic_scope(tshark, path, decode, key_type, metadata)})"
            if frames:
                selected = " ".join(str(number) for number in sorted(frames))
                scope = f"({scope}) && frame.number in {{{selected}}}"
            eligible = {int(row[0]) for row in tshark.fields(path, ("frame.number",), scope, decode)}
            if not eligible:
                raise CaptureUnavailable("no eligible protected frames found")
            evidence_filter = f"({scope}) && ({rule.evidence})"
            keyfile = tshark.root / "candidate.keys"
            keyfile.touch(mode=0o600)
            auxiliary = _auxiliary_wireguard_lines(adapter, key_type, metadata)
            if protocol == "quic":
                # TShark initializes both 1-RTT directions together. Supply a
                # placeholder for the opposite direction and never score it.
                opposite = "SERVER" if key_type.startswith("CLIENT") else "CLIENT"
                auxiliary = _tls_line(bytes(len(candidate)), f"{opposite}_TRAFFIC_SECRET_0", metadata) + "\n"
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
                return CaptureResult("decryption_observed", protocol, min(gained), rule.evidence_type)
            if eligible <= baseline:
                raise CaptureUnavailable("eligible frames already show decryption without the candidate")
    except OSError:
        return CaptureResult(UNAVAILABLE, protocol, reason="capture or temporary key file is inaccessible")
    except CaptureUnavailable as exc:
        return CaptureResult(UNAVAILABLE, protocol, reason=str(exc))
    return CaptureResult(NO_MATCH, protocol)


def inspect_capture(path: Path, protocol: str = "", decode_as: str = "") -> dict:
    """Inventory dissections and protected frame prerequisites for explicit jobs."""
    from memdiver.engine.resources.builtin_oracle import registered_resource_types

    registered_resource_types()
    result: dict = {
        "protocols": [],
        "sessions": [],
        "sessions_truncated": False,
        "adapters": [
            {
                "protocol": adapter.protocol,
                "versions": adapter.versions,
                "key_types": [*adapter.tshark, *([adapter.native_key_type] if adapter.native_key_type else [])],
                "prerequisites": adapter.prerequisites,
            }
            for adapter in ADAPTERS.values()
        ],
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
                rules = list(current.tshark.values())
                filters = {rule.protected for rule in rules}
                if current.protocol == "tls":
                    filters.add("tls.record.content_type == 23 || tls.record.opaque_type == 23")
                if current.protocol == "wireguard":
                    filters.add("wg.type == 4")
                if current.protocol == "openvpn":
                    filters.add("udp && (openvpn.opcode == 6 || openvpn.opcode == 9)")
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
                identifiers: dict[str, set[str]] = {}
                identifier = current.session_identifier
                if identifier:
                    name, field, condition = identifier
                    display = f"({current.dissector}) && ({condition})"
                    for tcp, udp, value in tshark.fields(path, ("tcp.stream", "udp.stream", field), display, decode):
                        stream = f"tcp:{tcp}" if tcp else f"udp:{udp}"
                        identifiers.setdefault(stream, set()).update(value.replace(":", "").split(","))

                result["sessions_truncated"] |= len(streams) > 256
                for stream, frames in islice(streams.items(), 256):
                    missing = [] if frames else ["protected frames"]
                    session_identifiers = {}
                    if identifier:
                        values = sorted(identifiers.get(stream, set()) - {""})
                        session_identifiers[name] = values
                        if not values:
                            missing.append(f"handshake with {name}")
                    if current.protocol == "openvpn":
                        missing.extend(("cipher", "framing", "implicit_iv"))
                    result["sessions"].append({
                        "protocol": current.protocol,
                        "stream": stream,
                        "protected_frames": frames[:256],
                        "protected_frame_count": len(frames),
                        "missing_prerequisites": missing,
                        "session_identifiers": session_identifiers,
                        "unsupported_key_types": missing_tool,
                    })
    except CaptureUnavailable as exc:
        result["reason"] = str(exc)
        if protocol in ("", "dtls"):
            from memdiver.engine.resources.dtls_pcap import DtlsPcapResource

            sessions: dict[str, set[int]] = {}
            try:
                for record in DtlsPcapResource(path, decode_as=decode_as).challenges():
                    if record.frame is not None and record.derivation and record.derivation.client_random:
                        random = record.derivation.client_random.hex()
                        sessions.setdefault(random, set()).add(record.frame)
            except ValueError:
                pass
            if sessions and "dtls" not in result["protocols"]:
                result["protocols"].append("dtls")
            result["sessions"].extend({
                "protocol": "dtls", "stream": random,
                "protected_frames": sorted(frames)[:256],
                "protected_frame_count": len(frames),
                "missing_prerequisites": [],
                "unsupported_key_types": [key for key in ADAPTERS["dtls"].tshark if key != "CLIENT_RANDOM"],
                "session_identifiers": {"client_random": [random]},
            } for random, frames in sessions.items())
    return result
