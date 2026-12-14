# SPDX-License-Identifier: Apache-2.0
"""vestmd CLI: validate policies and run keyless HTTP API v1 server."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from vestmd.engine import VestEngine
from vestmd.parser import load_policies_dir
from vestmd.server import create_server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="vestmd", description="VEST.md JIT least-privilege policy engine")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_val = sub.add_parser("validate", help="Validate all VEST.md policies in a directory")
    p_val.add_argument("--dir", default="policies", help="Policies directory (default: policies)")

    p_srv = sub.add_parser("serve", help="Run keyless HTTP API v1 + OpenID AuthZEN 1.0 server")
    p_srv.add_argument("--dir", default="policies", help="Policies directory (default: policies)")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8081)

    args = parser.parse_args(argv)
    if args.cmd == "validate":
        policies = load_policies_dir(Path(args.dir))
        print(f"OK: validated {len(policies)} VEST.md policies: {', '.join(sorted(policies.keys()))}")
        return 0
    if args.cmd == "serve":
        engine = VestEngine.from_dir(Path(args.dir))
        srv = create_server(engine, host=args.host, port=args.port)
        print(f"vestmd HTTP API v1 + AuthZEN 1.0 listening on http://{args.host}:{args.port} ({len(engine.policies)} policies)")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            srv.shutdown()
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
