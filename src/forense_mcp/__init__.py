import argparse
import sys


def main(argv: list[str] | None = None) -> None:
    """forense-mcp --case <run_dir>: serve one case over stdio; refuse to start if its integrity check fails."""
    from .case import IntegrityError
    from .server import build_server

    parser = argparse.ArgumentParser(prog="forense-mcp", description="Read-only forensic MCP server for one case")
    parser.add_argument("--case", required=True, help="scenario run folder (evidence/ + MANIFEST.sha256)")
    parser.add_argument("--scope", choices=("window", "all"), default="window",
                        help="window (default): only the investigation window; all: whole files, exploration only")
    parser.add_argument("--window", nargs=2, metavar=("START", "END"),
                        help="investigation window set by the analyst, ISO 8601 UTC (e.g. 2026-10-22T10:50:00Z); "
                             "replaces the one derived from the run metadata")
    args = parser.parse_args(argv)
    try:
        server = build_server(args.case, args.scope, window=args.window)
    except (IntegrityError, FileNotFoundError, ValueError) as e:
        print(f"forense-mcp: refusing to start: {e}", file=sys.stderr)
        sys.exit(2)
    server.run(transport="stdio", show_banner=False)
