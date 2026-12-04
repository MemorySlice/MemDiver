"""Message decoding for the listing (passwords redacted)."""

from __future__ import annotations

import struct

from .wire import MSG_NAMES, Reader


def printable(data: bytes, limit: int = 80) -> str:
    escapes = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}
    text = data.decode("utf-8", "replace")
    shown = "".join(escapes.get(char, char if char.isprintable() else "\\x%02x" % (ord(char) & 0xFF))
                    for char in text)
    return '"%s"%s' % (shown[:limit], "..." if len(shown) > limit else "")


def summarize_userauth_request(reader: Reader, context: dict) -> str:
    user, service, method = reader.text(), reader.text(), reader.text()
    is_publickey = method.startswith("publickey")  # also publickey-hostbound-v00@openssh.com
    context["auth_method"] = "publickey" if is_publickey else method
    summary = "user=%s service=%s method=%s" % (user, service, method)
    if method == "password":
        changing = reader.boolean()
        summary += " <password redacted, %d bytes>" % len(reader.string())
        if changing:
            summary += " <new password redacted, %d bytes>" % len(reader.string())
    elif is_publickey:
        has_signature, algorithm = reader.boolean(), reader.text()
        summary += " key=%s signature=%s" % (algorithm, "yes" if has_signature else "no")
    return summary


def summarize_ext_info(reader: Reader, _context: dict) -> str:
    names = []
    for _ in range(min(reader.u32(), 32)):
        names.append(reader.text())
        reader.string()
    return "extensions=" + ",".join(names)


def summarize_channel_request(reader: Reader, _context: dict) -> str:
    channel, request, want_reply = reader.u32(), reader.text(), reader.boolean()
    summary = "ch=%d %s want_reply=%s" % (channel, request, "yes" if want_reply else "no")
    if request in ("exec", "subsystem"):
        summary += " " + printable(reader.string())
    elif request == "exit-status":
        summary += " status=%d" % reader.u32()
    elif request in ("exit-signal", "signal"):
        summary += " signal=%s" % reader.text()
    elif request == "env":
        name = reader.text()
        summary += " %s=%s" % (name, printable(reader.string(), 40))
    elif request == "pty-req":
        summary += " term=%s" % reader.text()
    return summary


def summarize_userauth_info(reader: Reader, context: dict) -> str:
    method = context.get("auth_method", "")
    if method == "publickey":
        return "key=%s" % reader.text()
    if method == "keyboard-interactive":
        name, instruction = reader.text(), reader.text()
        reader.string()  # language tag
        return "name=%s instruction=%s prompts=%d" % (printable(name.encode(), 30),
                                                      printable(instruction.encode(), 30), reader.u32())
    return "method-specific (%s)" % (method or "unknown method")


SUMMARIZERS = {
    1: lambda r, c: "reason=%d %s" % (r.u32(), printable(r.string(), 60)),
    2: lambda r, c: "%d bytes" % len(r.string()),
    4: lambda r, c: "always_display=%s %s" % (r.boolean(), printable(r.string(), 60)),
    5: lambda r, c: "service=%s" % r.text(),
    6: lambda r, c: "service=%s" % r.text(),
    7: summarize_ext_info,
    20: lambda r, c: "rekey requested",
    50: summarize_userauth_request,
    51: lambda r, c: "methods=%s partial=%s" % (",".join(r.name_list()), r.boolean()),
    53: lambda r, c: printable(r.string(), 60),
    60: summarize_userauth_info,
    61: lambda r, c: "<%d responses redacted>" % r.u32(),
    80: lambda r, c: "%s want_reply=%s" % (r.text(), r.boolean()),
    90: lambda r, c: "type=%s sender=%d window=%d max_packet=%d" % (r.text(), r.u32(), r.u32(), r.u32()),
    91: lambda r, c: "ch=%d sender=%d window=%d max_packet=%d" % (r.u32(), r.u32(), r.u32(), r.u32()),
    92: lambda r, c: "ch=%d reason=%d %s" % (r.u32(), r.u32(), printable(r.string(), 60)),
    93: lambda r, c: "ch=%d +%d bytes" % (r.u32(), r.u32()),
    94: lambda r, c: "ch=%d %s" % (r.u32(), printable(r.string())),
    95: lambda r, c: "ch=%d type=%d %s" % (r.u32(), r.u32(), printable(r.string())),
    96: lambda r, c: "ch=%d" % r.u32(),
    97: lambda r, c: "ch=%d" % r.u32(),
    98: summarize_channel_request,
    99: lambda r, c: "ch=%d" % r.u32(),
    100: lambda r, c: "ch=%d" % r.u32(),
}
# SSH message names, not credentials
USERAUTH_60_NAMES = {"publickey": "USERAUTH_PK_OK", "password": "USERAUTH_PASSWD_CHANGEREQ",  # nosec B105
                     "keyboard-interactive": "USERAUTH_INFO_REQUEST"}


def message_name(number: int, context: dict) -> str:
    if number == 60:
        return USERAUTH_60_NAMES.get(context.get("auth_method", ""), "USERAUTH_60")
    if number == 61:
        return "USERAUTH_INFO_RESPONSE"
    return MSG_NAMES.get(number, "MSG_%d" % number)


def summarize(payload: bytes, context: dict) -> str:
    summarizer = SUMMARIZERS.get(payload[0])
    if summarizer is None:
        return ""
    try:
        return summarizer(Reader(payload, 1), context)
    except (ValueError, struct.error, IndexError):
        return "(malformed)"
