"""``python -m sec_portfolio.mcpguard``: dry-run the policy over a request corpus.

The CLI loads a policy file and a tool catalogue, replays requests from a JSONL
file, prints one JSON-RPC response per line, and appends one audit record per
request. It does not spawn or contact an MCP server: a forwarded call is audited
as ``UPSTREAM_ERROR`` because nothing executes it.

Policy file shape::

    {"identities": {"agent-a": {"allowed_tools": ["fs.read", "secrets:read"],
                                 "workspace_root": "/srv/workspace",
                                 "pinned": {"fs.read": "<sha256>"}}}}
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from .policy import UNIDENTIFIED, Policy, PolicyRegistry
from .proxy import FileTransport, MCPGuard

EXIT_OK, EXIT_INPUT_ERROR = 0, 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m sec_portfolio.mcpguard",
        description="Replay MCP JSON-RPC requests through the deny-by-default guard.",
    )
    parser.add_argument("--policy", required=True, type=Path, help="identity policy JSON")
    parser.add_argument("--tools", required=True, type=Path, help="tool catalogue JSON")
    parser.add_argument("--requests", required=True, type=Path, help="JSONL request corpus")
    parser.add_argument("--audit", required=True, type=Path, help="JSONL audit log to append to")
    parser.add_argument("--server", default="upstream", help="server name recorded in the audit")
    return parser


def load_policies(path: Path) -> PolicyRegistry:
    payload = json.loads(path.read_text(encoding="utf-8"))
    identities = payload.get("identities", payload)
    registry = PolicyRegistry()
    for identity, spec in identities.items():
        registry.register(
            Policy(
                identity=identity,
                allowed_tools=set(spec.get("allowed_tools", ())),
                workspace_root=Path(spec["workspace_root"]),
                pinned=dict(spec.get("pinned", {})),
            )
        )
    return registry


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        registry = load_policies(args.policy)
        transport = FileTransport(args.tools)
        entries = [
            json.loads(line)
            for line in args.requests.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
    except (OSError, ValueError, KeyError, AttributeError, TypeError) as exc:
        print(f"mcpguard: cannot read input: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    guard = MCPGuard(registry, args.audit, transport, server=args.server)
    for entry in entries:
        request = entry.get("request", entry) if isinstance(entry, dict) else entry
        identity = entry.get("identity") if isinstance(entry, dict) else None
        if not isinstance(identity, str) or not identity:
            # Never default an identity: an unnamed principal is unidentified and
            # therefore denied, even if a policy happens to be called "anonymous".
            identity = UNIDENTIFIED
        print(json.dumps(guard.handle(request, identity), sort_keys=True))
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
