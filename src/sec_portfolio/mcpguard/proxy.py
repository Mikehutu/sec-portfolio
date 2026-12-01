"""Deny-by-default JSON-RPC 2.0 proxy in front of an MCP server.

The proxy decides; the upstream executes. Every handled request appends exactly
one JSONL audit record, whether the decision is ALLOW or DENY.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .policy import (
    ALLOW,
    DENY,
    Policy,
    PolicyDenied,
    PolicyRegistry,
    ReasonCode,
    canonical_arg_hash,
    canonical_tool_hash,
    check_escalation,
    validate_arguments,
)

Upstream = Callable[[dict[str, Any]], dict[str, Any]]

JSONRPC_VERSION = "2.0"
ERR_INVALID_REQUEST = -32600
ERR_METHOD_NOT_FOUND = -32601
ERR_INVALID_PARAMS = -32602
ERR_UPSTREAM = -32000
ERR_POLICY_DENIED = -32001


class ToolCallParams(BaseModel):
    """MCP ``tools/call`` params. Extra keys are a deny, not a pass-through."""

    model_config = ConfigDict(extra="forbid")

    name: str
    arguments: dict[str, Any] = Field(default_factory=dict)


class FileTransport:
    """In-process transport serving a tool catalogue from disk.

    It never executes a tool: ``tools/call`` returns an upstream error, which the
    guard audits as ``UPSTREAM_ERROR``. That is the honest dry-run behaviour of
    the CLI and it keeps the test suite offline.
    """

    def __init__(self, tools_path: Path | str) -> None:
        payload = json.loads(Path(tools_path).read_text(encoding="utf-8"))
        tools = payload["tools"] if isinstance(payload, Mapping) else payload
        self.tools = list(tools)

    def __call__(self, request: Mapping[str, Any]) -> dict[str, Any]:
        if request.get("method") == "tools/list":
            return {
                "jsonrpc": JSONRPC_VERSION,
                "id": request.get("id"),
                "result": {"tools": self.tools},
            }
        return {
            "jsonrpc": JSONRPC_VERSION,
            "id": request.get("id"),
            "error": {
                "code": ERR_UPSTREAM,
                "message": "dry run: no live MCP server attached, call not forwarded",
            },
        }


class MCPGuard:
    """Applies a per-identity policy to JSON-RPC messages, then forwards or denies."""

    def __init__(
        self,
        registry: PolicyRegistry,
        audit_path: Path | str,
        upstream: Upstream | None = None,
        server: str = "upstream",
    ) -> None:
        self.registry = registry
        self.audit_path = Path(audit_path)
        self.upstream = upstream
        self.server = server

    def handle(self, request: Any, identity: str) -> dict[str, Any]:
        """Return a JSON-RPC 2.0 response with ``id`` preserved; audit one record."""
        if not isinstance(request, Mapping):
            return self._deny(
                None, identity, None, None, ReasonCode.SCHEMA_INVALID, "request must be an object"
            )
        request_id = request.get("id")
        try:
            policy = self.registry.get(identity)
        except PolicyDenied as denied:
            return self._deny(
                request_id,
                identity,
                _tool_hint(request),
                None,
                denied.reason,
                denied.detail,
                code=ERR_POLICY_DENIED,
            )

        if request.get("jsonrpc") != JSONRPC_VERSION:
            return self._deny(
                request_id,
                identity,
                _tool_hint(request),
                None,
                ReasonCode.SCHEMA_INVALID,
                "jsonrpc must be '2.0'",
                code=ERR_INVALID_REQUEST,
            )

        method = request.get("method")
        params = request.get("params", {})
        if not isinstance(method, str) or not isinstance(params, Mapping):
            return self._deny(
                request_id,
                identity,
                None,
                None,
                ReasonCode.SCHEMA_INVALID,
                "method must be a string and params an object",
                code=ERR_INVALID_REQUEST,
            )

        if method == "tools/list":
            return self._tools_list(request_id, policy, identity)
        if method != "tools/call":
            return self._deny(
                request_id,
                identity,
                None,
                None,
                ReasonCode.TOOL_NOT_ALLOWED,
                f"method {method!r} is not allowed by this proxy",
                code=ERR_METHOD_NOT_FOUND,
            )
        return self._tools_call(request_id, policy, identity, params)

    def _tools_call(
        self, request_id: Any, policy: Policy, identity: str, params: Mapping[str, Any]
    ) -> dict[str, Any]:
        try:
            call = ToolCallParams.model_validate(dict(params))
        except ValidationError as exc:
            return self._deny(
                request_id,
                identity,
                None,
                None,
                ReasonCode.SCHEMA_INVALID,
                _pydantic_detail(exc),
                code=ERR_INVALID_PARAMS,
            )

        tool_name = call.name
        if tool_name not in policy.tools:
            return self._deny(
                request_id,
                identity,
                tool_name,
                call.arguments,
                ReasonCode.TOOL_NOT_ALLOWED,
                f"{tool_name!r} is not in the allowlist for {identity!r}",
            )

        try:
            listing = self._fetch_listing()
        except PolicyDenied as denied:
            return self._deny(
                request_id,
                identity,
                tool_name,
                call.arguments,
                denied.reason,
                denied.detail,
                code=ERR_UPSTREAM,
            )

        spec = listing.get(tool_name)
        if spec is None:
            return self._deny(
                request_id,
                identity,
                tool_name,
                call.arguments,
                ReasonCode.TOOL_NOT_ALLOWED,
                f"{tool_name!r} is absent from the upstream tool listing",
            )

        pinned = policy.pinned.get(tool_name)
        if pinned is None:
            return self._deny(
                request_id,
                identity,
                tool_name,
                call.arguments,
                ReasonCode.DESCRIPTION_DRIFT,
                f"{tool_name!r} has no pinned description hash; integrity is unverifiable",
            )
        try:
            actual = canonical_tool_hash(spec)
        except (TypeError, ValueError, RecursionError):
            return self._deny(
                request_id,
                identity,
                tool_name,
                call.arguments,
                ReasonCode.DESCRIPTION_DRIFT,
                f"{tool_name!r} definition could not be canonicalised; integrity is unverifiable",
            )
        if actual != pinned:
            return self._deny(
                request_id,
                identity,
                tool_name,
                call.arguments,
                ReasonCode.DESCRIPTION_DRIFT,
                f"{tool_name!r} definition changed: pinned {pinned[:12]}..., "
                f"upstream {actual[:12]}...",
            )

        try:
            validate_arguments(spec.get("inputSchema"), call.arguments)
            check_escalation(policy, tool_name, call.arguments)
        except PolicyDenied as denied:
            code = (
                ERR_INVALID_PARAMS
                if denied.reason is ReasonCode.SCHEMA_INVALID
                else ERR_POLICY_DENIED
            )
            return self._deny(
                request_id,
                identity,
                tool_name,
                call.arguments,
                denied.reason,
                denied.detail,
                code=code,
            )
        except (TypeError, ValueError, OSError, RecursionError) as exc:
            # Arguments that cannot be evaluated (embedded NUL, nesting beyond the
            # recursion limit) are a deny with one audit record, never a crash that
            # skips the log.
            return self._deny(
                request_id,
                identity,
                tool_name,
                call.arguments,
                ReasonCode.SCHEMA_INVALID,
                f"arguments could not be evaluated: {type(exc).__name__}",
                code=ERR_INVALID_PARAMS,
            )

        return self._forward(request_id, identity, tool_name, call.arguments)

    def _forward(
        self,
        request_id: Any,
        identity: str,
        tool_name: str,
        arguments: Mapping[str, Any],
    ) -> dict[str, Any]:
        if self.upstream is None:
            return self._deny(
                request_id,
                identity,
                tool_name,
                arguments,
                ReasonCode.UPSTREAM_ERROR,
                "no upstream transport configured; call not forwarded",
                code=ERR_UPSTREAM,
            )
        message = {
            "jsonrpc": JSONRPC_VERSION,
            "id": request_id,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": dict(arguments)},
        }
        try:
            response = self.upstream(message)
        except Exception as exc:  # noqa: BLE001 - a transport failure is audited, not raised
            return self._deny(
                request_id,
                identity,
                tool_name,
                arguments,
                ReasonCode.UPSTREAM_ERROR,
                f"upstream transport raised {type(exc).__name__}",
                code=ERR_UPSTREAM,
            )
        if not isinstance(response, Mapping):
            return self._deny(
                request_id,
                identity,
                tool_name,
                arguments,
                ReasonCode.UPSTREAM_ERROR,
                "upstream returned a non-object response",
                code=ERR_UPSTREAM,
            )
        if "error" in response:
            return self._deny(
                request_id,
                identity,
                tool_name,
                arguments,
                ReasonCode.UPSTREAM_ERROR,
                "upstream returned an error response",
                code=ERR_UPSTREAM,
            )

        self._audit(identity, tool_name, ALLOW, None, arguments)
        return {"jsonrpc": JSONRPC_VERSION, "id": request_id, "result": response.get("result")}

    def _tools_list(self, request_id: Any, policy: Policy, identity: str) -> dict[str, Any]:
        try:
            listing = self._fetch_listing()
        except PolicyDenied as denied:
            return self._deny(
                request_id, identity, None, None, denied.reason, denied.detail, code=ERR_UPSTREAM
            )

        visible: list[dict[str, Any]] = []
        drifted: list[str] = []
        for spec in listing.values():
            name = spec.get("name")
            if not isinstance(name, str) or name not in policy.tools:
                continue
            pinned = policy.pinned.get(name)
            if pinned is None:
                drifted.append(name)
                continue
            try:
                actual = canonical_tool_hash(spec)
            except (TypeError, ValueError, RecursionError):
                drifted.append(name)  # unhashable definition cannot match a pin
                continue
            if actual != pinned:
                drifted.append(name)
                continue
            visible.append(
                {
                    "name": name,
                    "description": spec.get("description", ""),
                    "inputSchema": spec.get("inputSchema", {}),
                }
            )

        if drifted:
            return self._deny(
                request_id,
                identity,
                drifted[0],
                None,
                ReasonCode.DESCRIPTION_DRIFT,
                f"pinned description changed for: {', '.join(sorted(drifted))}",
            )

        self._audit(identity, None, ALLOW, None, None)
        return {"jsonrpc": JSONRPC_VERSION, "id": request_id, "result": {"tools": visible}}

    def _fetch_listing(self) -> dict[str, Mapping[str, Any]]:
        """Fetch ``tools/list`` fresh on every call so a rug pull is not cached away."""
        if self.upstream is None:
            raise PolicyDenied(ReasonCode.UPSTREAM_ERROR, "no upstream transport configured")
        message = {
            "jsonrpc": JSONRPC_VERSION,
            "id": "mcpguard-tools-list",
            "method": "tools/list",
            "params": {},
        }
        try:
            response = self.upstream(message)
        except Exception as exc:  # noqa: BLE001
            raise PolicyDenied(
                ReasonCode.UPSTREAM_ERROR,
                f"upstream transport raised {type(exc).__name__}",
            ) from exc
        if not isinstance(response, Mapping) or "error" in response:
            raise PolicyDenied(ReasonCode.UPSTREAM_ERROR, "upstream tools/list failed")
        result = response.get("result")
        tools = result.get("tools") if isinstance(result, Mapping) else None
        if not isinstance(tools, list):
            raise PolicyDenied(
                ReasonCode.UPSTREAM_ERROR, "upstream tools/list result has no tools array"
            )
        listing: dict[str, Mapping[str, Any]] = {}
        for tool in tools:
            if isinstance(tool, Mapping) and isinstance(tool.get("name"), str):
                listing[tool["name"]] = tool
        return listing

    def _deny(
        self,
        request_id: Any,
        identity: str,
        tool: str | None,
        arguments: Mapping[str, Any] | None,
        reason: ReasonCode,
        detail: str,
        code: int | None = None,
    ) -> dict[str, Any]:
        self._audit(identity, tool, DENY, reason, arguments)
        return {
            "jsonrpc": JSONRPC_VERSION,
            "id": request_id,
            "error": {
                "code": ERR_POLICY_DENIED if code is None else code,
                "message": reason.value,
                "data": {"reason": reason.value, "detail": detail},
            },
        }

    def _audit(
        self,
        identity: str,
        tool: str | None,
        decision: str,
        reason: ReasonCode | None,
        arguments: Mapping[str, Any] | None,
    ) -> None:
        record = {
            "ts": datetime.now(UTC).isoformat(timespec="seconds"),
            "identity": identity,
            "server": self.server,
            "tool": tool,
            "decision": decision,
            "reason": reason.value if reason is not None else None,
            "arg_hash": canonical_arg_hash(arguments),
        }
        self.audit_path.parent.mkdir(parents=True, exist_ok=True)
        # Owner-only, append-only, and refuse a pre-planted symlink: the audit path
        # must not become a write primitive into a location the caller chose.
        fd = os.open(
            self.audit_path,
            os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        try:
            # O_CREAT's mode only applies when the file is created, so a
            # pre-existing file is tightened explicitly.
            os.fchmod(fd, 0o600)
        except OSError:
            os.close(fd)
            raise
        with os.fdopen(fd, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True) + "\n")


def _tool_hint(request: Mapping[str, Any]) -> str | None:
    params = request.get("params")
    name = params.get("name") if isinstance(params, Mapping) else None
    return name if isinstance(name, str) else None


def _pydantic_detail(exc: ValidationError) -> str:
    first = exc.errors()[0]
    location = ".".join(str(part) for part in first.get("loc", ())) or "params"
    return f"{location}: {first.get('msg', 'invalid')}"
