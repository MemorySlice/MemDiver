"""CLI parsers: ui / notebook / analyze / scan / mcp / batch / web.

Moved verbatim out of ``cli.main._build_parser`` (H12 move-only split);
``add_dataset_parsers`` adds them to the top-level subparsers in their
historical order.
"""

from .._shared import add_force_memory_argument


def add_dataset_parsers(sub) -> None:
    """Add this family's subcommands to *sub*, in their historical order."""
    sub.add_parser("ui", help='Launch interactive Marimo UI (needs: pip install "memdiver[marimo]")').add_argument("extra_args", nargs="*", default=[])
    nb = sub.add_parser("notebook", help="Open the case-explorer notebook on a case (needs the marimo extra)")
    nb.add_argument("case", help="Case directory or bare case name")
    nb.add_argument("--edit", action="store_true", help="Open for editing instead of as an app")
    nb.add_argument("--port", type=int, default=None, help="Port for the marimo server")
    nb.add_argument("--headless", action="store_true", help="Do not open a browser")
    az = sub.add_parser("analyze", help="Analyze library directories")
    az.add_argument("library_dirs", nargs="+", help="Library directory paths")
    az.add_argument("--phase", required=True, help="Lifecycle phase")
    az.add_argument("--protocol-version", required=True, help="Protocol version")
    az.add_argument("--keylog-filename", default="keylog.csv")
    az.add_argument("--template", default="Auto-detect")
    az.add_argument("--max-runs", type=int, default=10)
    az.add_argument("--normalize", action="store_true")
    az.add_argument("--no-expand", action="store_true", help="Skip key expansion")
    az.add_argument("-o", "--output", help="Output JSON file")
    add_force_memory_argument(az)
    az.add_argument("-v", "--verbose", action="store_true")
    # scan
    sc = sub.add_parser("scan", help="Scan dataset root")
    sc.add_argument("--root", required=True, help="Dataset root path")
    sc.add_argument("--keylog-filename", default="keylog.csv")
    sc.add_argument("--protocols", nargs="*", help="Protocol names to scan")
    sc.add_argument("-o", "--output", help="Output JSON file")
    sc.add_argument("-v", "--verbose", action="store_true")
    # mcp
    mc = sub.add_parser("mcp", help="Start MCP server for AI integration (included in the base install)")
    mc.add_argument("--sse", action="store_true", help="Use SSE transport instead of stdio")
    mc.add_argument("--port", type=int, default=8080, help="SSE port (default: 8080)")
    mc.add_argument("-v", "--verbose", action="store_true")
    # batch
    bt = sub.add_parser("batch", help="Run batch analysis from config")
    bt.add_argument("--config", required=True, help="Batch config JSON file")
    bt.add_argument("-w", "--workers", type=int, default=1,
                    help="Number of parallel workers (default: 1)")
    bt.add_argument("-o", "--output", help="Output file")
    bt.add_argument("--output-format", choices=["json", "jsonl"], default=None,
                    help="Output format (overrides config); default: from config or 'json'")
    bt.add_argument("-v", "--verbose", action="store_true")
    add_force_memory_argument(bt)
    # web (FastAPI + React — also the default when no command given)
    wp = sub.add_parser("web", help="Launch FastAPI + React web application (included in the base install)")
    # default=None, not 8080: an explicit 8080 here would always beat
    # MEMDIVER_PORT / .env, so the env var could never take effect.
    wp.add_argument("--port", type=int, default=None,
                    help="Server port (default: $MEMDIVER_PORT or 8080)")
