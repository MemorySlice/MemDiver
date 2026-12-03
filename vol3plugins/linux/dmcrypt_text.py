"""Human-readable output for the native dm-crypt CLI."""
import argparse
from collections import Counter
import os
import re
import sys
import textwrap


_DIGEST = re.compile(r"digest (\S+) matched \(header @0x[0-9a-f]+\)")
_PAGE = re.compile(r"(.*unit at dm sector \d+) decrypts to the resident dm page \((\d+) bytes\)")
_XFS = re.compile(
    r"(.*unit 0) decrypts to xfs \((\d+) bits: XFSB, (\d+)-byte blocks, "
    r"(\d+)-byte sectors(, v5 sb_crc ok)?\)"
)
_VERIFICATION_NAMES = {"xfs": "XFS", "pagecache-pair": "page match"}


def report_wanted():
    return not any(
        name.startswith(arg.partition("=")[0])
        for arg in sys.argv[1:] if arg.startswith("--") and len(arg.partition("=")[0]) > 2
        for name in ("--filters", "--hide-columns")
    )


def _output_path(filename):
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("-o", "--output-dir", default=os.getcwd())
    options, _ = parser.parse_known_args()
    return os.path.join(options.output_dir, filename)


def _table(headers, rows):
    rows = [headers] + rows
    widths = [max(map(len, column)) for column in zip(*rows)]
    return ["  ".join(value.ljust(width) for value, width in zip(row, widths)).rstrip()
            for row in rows]


def _counts(checks):
    # These strings are verdict labels.
    labels = {"pass": "passed", "fail": "failed", "n/a": "not applicable",  # nosec B105
              "unavailable": "unavailable"}
    return ", ".join(f"{count} {labels.get(status, status)}"
                     for status, count in checks.items()) or "none"


def _digest_status(verdict):
    status, detail, _ = verdict.o2
    return "unavailable" if status == "n/a" and detail != "not a LUKS device" else status


def _decryption_status(verdict):
    status = verdict.o3[0]
    return "unavailable" if status == "n/a" else status


def _verification_name(verdict):
    checks = []
    if verdict.o2[0] == "pass":
        checks.append("LUKS digest")
    if verdict.o3[0] == "pass":
        evidence = verdict.o3[2]
        checks.append(_VERIFICATION_NAMES.get(evidence, evidence or "decryption"))
    label = " + ".join(checks)
    if verdict.status != "proven":
        return f"{verdict.status} ({label})" if label else verdict.status
    return label or verdict.status


def _overview(record):
    device, cfg, verdict = (record[k] for k in ("device", "cfg", "verdict"))
    probe = record.get("probe") or {}
    return (device.dm_name or "—", device.name, cfg.cipher_string if cfg else probe.get("cipher") or "—",
            str(len(verdict.key)) if verdict.key else "—",
            str(cfg.sector_size) if cfg else "—", _verification_name(verdict))


def _parameters(record):
    cfg = record["cfg"]
    backing = (f"{cfg.dev_name} ({cfg.disk_name})" if cfg else
               (record.get("probe") or {}).get("device") or "—")
    return (record["device"].dm_name or "—", "crypt", str(record["begin"]),
            str(record["length"]), backing)


def _digest_lines(verdict):
    status, detail, address = verdict.o2
    # These strings are verdict labels.
    label = {"pass": "PASS", "fail": "FAIL", "n/a": "NOT APPLICABLE",  # nosec B105
             "unavailable": "UNAVAILABLE"}[_digest_status(verdict)]
    lines = [f"    LUKS digest:  {label}"]
    match = _DIGEST.fullmatch(detail)
    if status == "pass" and match and address is not None:
        lines += [f"      Digest:     {match[1]}", f"      Header:     {address:#x}"]
    elif detail:
        lines.append(f"      Reason:     {detail}")
    return lines


def _decryption_lines(verdict):
    status, detail, evidence = verdict.o3
    page = _PAGE.fullmatch(detail)
    xfs = _XFS.fullmatch(detail)
    if status == "pass" and evidence == "pagecache-pair" and page:
        return ["    Decryption:   PASS - resident plaintext match",
                f"      Source:     {page[1]}", "      Reference:  resident dm page",
                f"      Compared:   {page[2]} bytes",
                "      Result:     decrypted data matches the resident page"]
    if status == "pass" and evidence == "xfs" and xfs:
        lines = ["    Decryption:   PASS - XFS structure", f"      Source:     {xfs[1]}",
                 "      Magic:      XFSB", f"      Block size: {xfs[3]} bytes",
                 f"      Sector size: {xfs[4]} bytes"]
        if xfs[5]:
            lines.append("      Superblock: version 5; sb_crc check passed")
        return lines + [f"      Annotation: {xfs[2]} bits, as reported by the check"]
    lines = [f"    Decryption:   {_decryption_status(verdict).upper()}"]
    return lines + ([f"      Detail:     {detail}"] if detail else [])


def _crypto_detail(detail):
    for pattern, description in (
        (r"essiv data \+ sha256\(data\) IV key \(([^()]+)\)",
         "ESSIV data key + SHA-256(data key) IV key"),
        (r"xts data\+tweak \(([^()]+)\)", "XTS data and tweak keys"),
    ):
        match = re.fullmatch(pattern, detail)
        if match:
            return [f"  Crypto detail:  {description}",
                    f"                  Internal implementation: {match[1]}"]
    return [f"  Crypto detail:  {detail}"] if detail else []


def _mapping_lines(record):
    device, cfg, verdict = (record[k] for k in ("device", "cfg", "verdict"))
    lines = [f"{device.name} ({device.dm_name or '—'})", "", "  UUID:",
             f"    {device.uuid or '—'}", "", f"  Cipher:         {_overview(record)[2]}"]
    if cfg and cfg.spec.ivmode:
        iv = cfg.spec.ivmode + (f":{cfg.spec.ivopts}" if cfg.spec.ivopts else "")
        lines.append(f"  IV generator:   {iv}")
    if verdict.key:
        lines += [f"  Key size:       {len(verdict.key)} bytes", f"  Key source:     {verdict.source}"]
    lines.append(f"  Offset(V):      {record['private']:#x}")
    if cfg and cfg.tfm_names:
        lines.append(f"  Driver:         {', '.join(cfg.tfm_names)}")
    recovery = record["recovery"]
    lines += _crypto_detail(recovery.detail if recovery else record.get("why", ""))
    if verdict.key:
        chunks = textwrap.wrap(verdict.key.hex(), 64)
        title = ("Key (hex)" if len(chunks) == 1 else "Key (hex; concatenate the two lines)"
                 if len(chunks) == 2 else "Key (hex; concatenate the lines)")
        lines += ["", f"  {title}:"] + ["    " + chunk for chunk in chunks]
    else:
        lines += ["", "  Key:            unavailable"]
    checks = verdict.oracle.partition(":")[0] if verdict.status == "proven" else verdict.oracle
    lines += ["", "  Verification:", f"    Status:       {verdict.status}", f"    Checks:       {checks}", ""]
    return lines + _digest_lines(verdict) + [""] + _decryption_lines(verdict)


def render(records, filename=None):
    verdicts = [record["verdict"] for record in records]
    statuses = Counter(v.status for v in verdicts)
    status = (f"all {len(records)} reported as proven" if records and len(statuses) == 1
              and "proven" in statuses else _counts(statuses))
    lines = ["Summary", f"  Mappings:          {len(records)}",
             f"  Recovered keys:    {sum(bool(v.key) for v in verdicts)}", f"  Status:            {status}", "",
             f"  LUKS digest:       {_counts(Counter(map(_digest_status, verdicts)))}",
             f"  Decryption checks: {_counts(Counter(map(_decryption_status, verdicts)))}"]
    evidence = Counter(v.o3[2] for v in verdicts if v.o3[0] == "pass")
    for kind, count in evidence.items():
        labels = {"xfs": "XFS structure check", "pagecache-pair": "resident plaintext page match"}
        label = labels.get(kind, f"{kind} check")
        suffix = ("es" if label.endswith("match") else "s") if count != 1 else ""
        lines.append(f"                     {count} {label}{suffix}")
    lines += ["", "", "Mapping overview", ""]
    lines += _table(("DM", "Name", "Cipher", "Key(B)", "Sector(B)", "Verification"),
                    [_overview(record) for record in records])
    lines += ["", "Key(B):    total recovered key material in bytes",
              "Sector(B): encryption unit size in bytes", "", "", "Mapping parameters", ""]
    lines += _table(("DM", "Target", "Start", "Length", "Backing device"),
                    [_parameters(record) for record in records])
    lines += ["", "Target start and length are expressed in 512-byte sectors."]
    for record in records:
        lines += ["", ""] + _mapping_lines(record)
    if filename:
        lines += ["", "", f"Exported: dmsetup ({_output_path(filename)})"]
    return lines
