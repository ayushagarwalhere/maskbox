"""maskbox command line: run the vault API and the read-only MCP server locally.

    maskbox up            vault API + dashboard and the MCP HTTP endpoint
    maskbox mcp --stdio   MCP server over stdio (Claude Desktop, Cursor)
    maskbox version
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from importlib import metadata

# Only the vault API may know where vault.db lives; never hand this to the MCP process.
VAULT_ONLY_ENV = ("MASKBOX_VAULT_DB",)


def version() -> str:
    try:
        return metadata.version("maskbox")
    except metadata.PackageNotFoundError:
        return "0.2.0+source"


def mcp_env(base: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in base.items() if k not in VAULT_ONLY_ENV}


def _cmd_up(args: argparse.Namespace) -> int:
    env = dict(os.environ)
    if args.data_dir:
        env["MASKBOX_DATA_DIR"] = os.path.abspath(args.data_dir)
    dashboard = f"http://{args.host}:{args.port}/"
    env.setdefault("MASKBOX_DASHBOARD_URL", dashboard)
    env.setdefault("MASKBOX_MCP_PUBLIC_URL", f"http://{args.host}:{args.mcp_port}/mcp")

    vault = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "vault_api.main:app",
         "--host", args.host, "--port", str(args.port)],
        env=env,
    )
    mcp = subprocess.Popen(
        [sys.executable, "-m", "mcp_server.server", "--transport", "streamable-http",
         "--host", args.host, "--port", str(args.mcp_port)],
        env=mcp_env(env),
    )
    print(f"maskbox {version()}: dashboard {dashboard}  MCP http://{args.host}:{args.mcp_port}/mcp  (Ctrl+C to stop)")
    procs = [vault, mcp]
    try:
        while all(p.poll() is None for p in procs):
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        for p in procs:
            if p.poll() is None:
                p.terminate()
        for p in procs:
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
    return max((p.returncode or 0) for p in procs)


def _cmd_mcp(args: argparse.Namespace) -> int:
    for key in VAULT_ONLY_ENV:
        os.environ.pop(key, None)
    from mcp_server import server

    transport = "stdio" if args.stdio else "streamable-http"
    sys.argv = ["maskbox-mcp", "--transport", transport, "--host", args.host, "--port", str(args.port)]
    server.main()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="maskbox", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    up = sub.add_parser("up", help="run the vault API and the MCP HTTP server")
    up.add_argument("--host", default="127.0.0.1")
    up.add_argument("--port", type=int, default=8000, help="vault API and dashboard port")
    up.add_argument("--mcp-port", type=int, default=8001)
    up.add_argument("--data-dir", help="where vault.db and aliases.db live (MASKBOX_DATA_DIR)")
    up.set_defaults(func=_cmd_up)

    mcp = sub.add_parser("mcp", help="run only the read-only MCP server")
    mode = mcp.add_mutually_exclusive_group()
    mode.add_argument("--stdio", action="store_true", help="stdio transport (default)")
    mode.add_argument("--http", action="store_true", help="streamable HTTP transport")
    mcp.add_argument("--host", default="127.0.0.1")
    mcp.add_argument("--port", type=int, default=8001)
    mcp.set_defaults(func=_cmd_mcp)

    ver = sub.add_parser("version", help="print the maskbox version")
    ver.set_defaults(func=lambda _args: print(version()) or 0)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "mcp" and not args.http:
        args.stdio = True
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
