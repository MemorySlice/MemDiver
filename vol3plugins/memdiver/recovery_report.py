"""Display recovery records in labeled lines for the Volatility quick renderer."""

from volatility3.framework import interfaces, renderers
from volatility3.framework.renderers import format_hints

from . import cli_epilogue


def _display(value):
    if isinstance(value, interfaces.renderers.BaseAbsentValue):
        return ""
    if isinstance(value, format_hints.Hex):
        return hex(value)
    return str(value)


def _lines(rows, columns, groups, empty_message, footer):
    seen = False
    for depth, values in rows:
        record = {column: _display(value) for (column, _), value in zip(columns, values)}
        if seen and depth == 0:
            yield 0, ("",)
        seen = True
        indent = "  " * depth
        if record.get("PID") == "-1":
            record.pop("PID")
        if record.get("Algorithm") == "-":
            for name in ("Bits", "VA", "Copies"):
                record.pop(name, None)
        if record.get("KeyType") == "-":
            record.pop("ShieldVA", None)
        for group in groups:
            fields = ["%s %s" % (name, record[name]) for name in group
                      if record.get(name) not in (None, "", "-")]
            if fields:
                yield 0, (indent + "   ".join(fields),)
    if not seen:
        yield 0, (empty_message,)
    if footer:
        yield 0, ("",)
        yield 0, (footer,)


def grid(title, columns, rows, groups, empty_message, export_path=None):
    if cli_epilogue.text_output_wanted():
        footer = "Exported: " + cli_epilogue.display_path(export_path) if export_path else ""
        if not cli_epilogue.flat_columns_requested():
            return renderers.TreeGrid([(title, str)], _lines(rows, columns, groups, empty_message, footer))
        if footer:
            cli_epilogue.schedule("\n" + footer, "always")
    return renderers.TreeGrid(columns, rows)
