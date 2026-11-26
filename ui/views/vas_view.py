"""Virtual Address Space navigator view."""

import logging
from typing import Any, Dict, List

from memdiver.ui.components import color_scheme as _cs
from memdiver.ui.components.html_builder import format_size as _format_size
from memdiver.ui.components.hex_renderer import _html_escape
from memdiver.ui.locales import _

logger = logging.getLogger("memdiver.ui.views.vas_view")

# RegionType enum value -> (label, color)
_REGION_COLORS: Dict[int, tuple] = {
    0x00: (_("Unknown"), _cs.TEXT_SECONDARY),
    0x01: (_("Heap"), _cs.VAS_HEAP),
    0x02: (_("Stack"), _cs.VAS_STACK),
    0x03: (_("Image"), _cs.VAS_IMAGE),
    0x04: (_("Mapped"), _cs.VAS_MAPPED),
    0x05: (_("Anonymous"), _cs.VAS_ANONYMOUS),
    0x06: (_("Shared"), _cs.VAS_SHARED),
    0xFF: (_("Other"), _cs.TEXT_SECONDARY),
}


def _region_label(region_type: int) -> str:
    return _REGION_COLORS.get(region_type, (_("Unknown"), "#808080"))[0]


def _region_color(region_type: int) -> str:
    return _REGION_COLORS.get(region_type, (_("Unknown"), "#808080"))[1]


def _protection_str(prot: int) -> str:
    """Format protection flags as RWX string."""
    r = "R" if prot & 0x01 else "-"
    w = "W" if prot & 0x02 else "-"
    x = "X" if prot & 0x04 else "-"
    return f"{r}{w}{x}"


def _is_captured(entry_base: int, entry_size: int, regions) -> bool:
    """Check for overlap with a stored Memory Region.

    This is a range-level indicator. Check the page map for byte coverage.
    """
    entry_end = entry_base + entry_size
    for r in regions:
        r_end = r.base_addr + r.region_size
        if entry_base < r_end and entry_end > r.base_addr:
            return True
    return False


def render_vas_map(mo, vas_entries, regions=None) -> Any:
    """Render VAS layout as a Plotly horizontal bar chart.

    Args:
        mo: marimo module.
        vas_entries: List of MslVasEntry objects.
        regions: Optional list of MslMemoryRegion for captured overlay.

    Returns:
        Plotly figure wrapped in mo.ui.plotly, or fallback message.
    """
    if not vas_entries:
        return mo.md(_("*No VAS map data available.*"))

    try:
        import plotly.graph_objects as go
    except ImportError:
        return mo.md(_("*Plotly required for VAS map visualization.*"))

    if regions is None:
        regions = []

    sorted_entries = sorted(vas_entries, key=lambda e: e.base_addr)
    labels, sizes, colors, hovers = [], [], [], []

    for entry in sorted_entries:
        rtype = _region_label(entry.region_type)
        captured = _is_captured(entry.base_addr, entry.region_size, regions)
        prot = _protection_str(entry.protection)
        color = _region_color(entry.region_type)
        if not captured:
            color = color + "40"  # 25% opacity

        labels.append(f"0x{entry.base_addr:X} [{rtype}]")
        sizes.append(entry.region_size)
        colors.append(color)
        status = _("Captured") if captured else _("Not captured")
        hovers.append(
            _(
                "Base: 0x{base:X}<br>"
                "Size: {size}<br>"
                "Type: {rtype}<br>"
                "Protection: {prot}<br>"
                "Path: {path}<br>"
                "Status: {status}"
            ).format(
                base=entry.base_addr,
                size=_format_size(entry.region_size),
                rtype=rtype,
                prot=prot,
                path=_html_escape(str(entry.mapped_path or "—")),
                status=status,
            )
        )

    fig = go.Figure(go.Bar(
        y=labels, x=sizes, orientation="h",
        marker_color=colors, hovertext=hovers, hoverinfo="text",
    ))
    fig.update_layout(
        title=_("Virtual Address Space Layout"),
        xaxis_title=_("Region Size (bytes)"),
        yaxis_title="",
        template="plotly_dark",
        paper_bgcolor="#1e1e1e",
        plot_bgcolor="#252526",
        font=dict(family="Cascadia Code, Fira Code, monospace", size=11),
        height=max(300, len(sorted_entries) * 28),
        margin=dict(l=180, r=20, t=40, b=40),
        yaxis=dict(autorange="reversed"),
    )
    return mo.ui.plotly(fig)


def render_vas_table(mo, vas_entries, regions=None) -> Any:
    """Render VAS details as an HTML table.

    Args:
        mo: marimo module.
        vas_entries: List of MslVasEntry objects.
        regions: Optional list of MslMemoryRegion for captured status.

    Returns:
        mo.Html with the VAS detail table.
    """
    from memdiver.ui.components import color_scheme as cs

    if not vas_entries:
        return mo.md(_("*No VAS map data available.*"))

    if regions is None:
        regions = []

    sorted_entries = sorted(vas_entries, key=lambda e: e.base_addr)
    th = f'padding:4px 8px;color:{cs.TEXT_SECONDARY};'
    header = (
        f'<tr>'
        f'<th style="{th}text-align:left;">{_("Base Address")}</th>'
        f'<th style="{th}text-align:left;">{_("End Address")}</th>'
        f'<th style="{th}text-align:right;">{_("Size")}</th>'
        f'<th style="{th}text-align:center;">{_("Type")}</th>'
        f'<th style="{th}text-align:center;">{_("Prot")}</th>'
        f'<th style="{th}text-align:left;">{_("Mapped Path")}</th>'
        f'<th style="{th}text-align:center;">{_("Captured")}</th>'
        f'</tr>'
    )

    rows = []
    for entry in sorted_entries:
        end_addr = entry.base_addr + entry.region_size
        rtype = _region_label(entry.region_type)
        color = _region_color(entry.region_type)
        prot = _protection_str(entry.protection)
        captured = _is_captured(entry.base_addr, entry.region_size, regions)
        cap_icon = "&#10003;" if captured else "&#10007;"
        cap_color = cs.ACCENT_GREEN if captured else cs.ACCENT_RED

        rows.append(
            f'<tr>'
            f'<td style="padding:3px 8px;color:{cs.ACCENT_CYAN};'
            f'font-family:monospace;">0x{entry.base_addr:X}</td>'
            f'<td style="padding:3px 8px;color:{cs.ACCENT_CYAN};'
            f'font-family:monospace;">0x{end_addr:X}</td>'
            f'<td style="padding:3px 8px;color:{cs.TEXT_PRIMARY};'
            f'text-align:right;">{_format_size(entry.region_size)}</td>'
            f'<td style="padding:3px 8px;color:{color};'
            f'text-align:center;">{rtype}</td>'
            f'<td style="padding:3px 8px;color:{cs.TEXT_PRIMARY};'
            f'text-align:center;font-family:monospace;">{prot}</td>'
            f'<td style="padding:3px 8px;color:{cs.TEXT_MUTED};">'
            f'{_html_escape(str(entry.mapped_path or "—"))}</td>'
            f'<td style="padding:3px 8px;color:{cap_color};'
            f'text-align:center;">{cap_icon}</td>'
            f'</tr>'
        )

    html = (
        f'{cs.BASE_CSS}'
        f'<div class="memdiver-panel">'
        f'<div class="memdiver-header">{_("VAS Map Details")}</div>'
        f'<table style="border-collapse:collapse;width:100%;">'
        f'<thead>{header}</thead>'
        f'<tbody>{"".join(rows)}</tbody>'
        f'</table></div>'
    )
    return mo.Html(html)
