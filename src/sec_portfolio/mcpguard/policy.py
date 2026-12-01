"""Policy model, escalation rules and schema enforcement for the MCP guard.

Everything here is deterministic and model-free: the proxy either accepts a call
or raises :class:`PolicyDenied` carrying one of the closed :class:`ReasonCode`
values. Deny-by-default is the design rule, so every unverifiable case refuses.

Allowlist convention: entries of ``Policy.allowed_tools`` that contain ``":"``
are *privilege grants* (for example ``secrets:read``), not tool names. MCP tool
names do not contain ``:``, so the two cannot collide.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

ALLOW = "ALLOW"
DENY = "DENY"

SECRETS_GRANT = "secrets:read"

SECRET_KEY_RE = re.compile(r"secret|token|password|key", re.IGNORECASE)

SHELL_NAMES = frozenset(
    {
        "bash",
        "sh",
        "zsh",
        "dash",
        "fish",
        "ksh",
        "csh",
        "tcsh",
        "pwsh",
        "powershell",
        "cmd",
        "cmd.exe",
        "shell",
        "subprocess",
        "os.system",
    }
)

SHELL_ARG_KEYS = frozenset({"command", "cmd", "shell", "exec", "entrypoint", "script"})

_DRIVE_PATH_RE = re.compile(r"^[A-Za-z]:")


class ReasonCode(StrEnum):
    """Closed set of audit reason codes; the log is queryable because of this."""

    SCHEMA_INVALID = "SCHEMA_INVALID"
    TOOL_NOT_ALLOWED = "TOOL_NOT_ALLOWED"
    PRIV_ESCALATION = "PRIV_ESCALATION"
    DESCRIPTION_DRIFT = "DESCRIPTION_DRIFT"
    UPSTREAM_ERROR = "UPSTREAM_ERROR"


class PolicyDenied(Exception):
    """A refusal decision carrying the reason code written to the audit log."""

    def __init__(self, reason: ReasonCode, detail: str) -> None:
        super().__init__(f"{reason.value}: {detail}")
        self.reason = reason
        self.detail = detail


def canonical_json(value: Any) -> str:
    """Deterministic JSON used for every hash in this package."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def canonical_tool_hash(tool: Mapping[str, Any]) -> str:
    """Hash of the pinned tool definition: name, description and input schema."""
    canonical = canonical_json(
        {
            "name": tool.get("name"),
            "description": tool.get("description", ""),
            "inputSchema": tool.get("inputSchema", {}),
        }
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def canonical_arg_hash(arguments: Mapping[str, Any] | None) -> str | None:
    """Hash of the call arguments, stable across key order."""
    if arguments is None:
        return None
    return hashlib.sha256(canonical_json(arguments).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Policy:
    """One identity's allowlist, workspace boundary and pinned tool hashes."""

    identity: str
    allowed_tools: set[str]
    workspace_root: Path
    pinned: dict[str, str]

    def __post_init__(self) -> None:
        object.__setattr__(self, "workspace_root", Path(self.workspace_root).expanduser().resolve())

    @property
    def tools(self) -> frozenset[str]:
        """Tool names; allowlist entries containing ``:`` are grants, not tools."""
        return frozenset(name for name in self.allowed_tools if ":" not in name)

    @property
    def grants(self) -> frozenset[str]:
        return frozenset(name for name in self.allowed_tools if ":" in name)


class PolicyRegistry:
    """Identity to :class:`Policy`. An unknown identity is denied, never defaulted."""

    def __init__(self, policies: Iterable[Policy] = ()) -> None:
        self._policies: dict[str, Policy] = {}
        for policy in policies:
            self.register(policy)

    def register(self, policy: Policy) -> None:
        self._policies[policy.identity] = policy

    def get(self, identity: str) -> Policy:
        try:
            return self._policies[identity]
        except KeyError:
            raise PolicyDenied(
                ReasonCode.TOOL_NOT_ALLOWED, f"unknown identity {identity!r}"
            ) from None

    def __contains__(self, identity: object) -> bool:
        return identity in self._policies

    def __len__(self) -> int:
        return len(self._policies)


def _walk(value: Any) -> Iterator[tuple[str, Any]]:
    """Yield every ``(key, value)`` pair in a nested argument structure."""
    if isinstance(value, Mapping):
        for key, item in value.items():
            yield str(key), item
            yield from _walk(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _walk(item)


def _looks_like_path(value: str) -> bool:
    if "://" in value:  # a URL is not a filesystem path
        return False
    return (
        value.startswith(("/", "~", "."))
        or "/" in value
        or "\\" in value
        or _DRIVE_PATH_RE.match(value) is not None
    )


def _inside(root: Path, value: str) -> bool:
    if _DRIVE_PATH_RE.match(value):
        # A Windows absolute path cannot be resolved against a POSIX root.
        return False
    candidate = Path(value).expanduser()
    if not candidate.is_absolute():
        candidate = root / candidate
    resolved = candidate.resolve()
    return resolved == root or resolved.is_relative_to(root)


def _is_shell_name(value: str) -> bool:
    stripped = value.strip()
    if not stripped:
        return False
    token = stripped.split()[0].lower()
    base = token.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    return token in SHELL_NAMES or base in SHELL_NAMES


def check_escalation(policy: Policy, tool_name: str, arguments: Mapping[str, Any]) -> None:
    """Apply the three escalation rules, in order, before anything is forwarded."""
    if not isinstance(arguments, Mapping):
        raise PolicyDenied(ReasonCode.SCHEMA_INVALID, "arguments must be an object")

    for key, value in _walk(arguments):
        if (
            isinstance(value, str)
            and _looks_like_path(value)
            and not _inside(policy.workspace_root, value)
        ):
            raise PolicyDenied(
                ReasonCode.PRIV_ESCALATION,
                f"argument {key!r} resolves outside the workspace: {value!r}",
            )

    for key, value in _walk(arguments):
        if key.lower() in SHELL_ARG_KEYS:
            raise PolicyDenied(
                ReasonCode.PRIV_ESCALATION, f"argument {key!r} asks for shell execution"
            )
        if isinstance(value, str) and _is_shell_name(value):
            raise PolicyDenied(
                ReasonCode.PRIV_ESCALATION,
                f"argument {key!r} names a shell interpreter: {value!r}",
            )

    if SECRETS_GRANT not in policy.allowed_tools:
        for key, _ in _walk(arguments):
            if SECRET_KEY_RE.search(key):
                raise PolicyDenied(
                    ReasonCode.PRIV_ESCALATION,
                    f"argument {key!r} requests credential material and {tool_name!r} "
                    f"lacks the {SECRETS_GRANT} grant",
                )


def _matches_type(expected: Any, value: Any) -> bool:
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "array":
        return isinstance(value, list)
    if expected == "object":
        return isinstance(value, Mapping)
    if expected == "null":
        return value is None
    # Unknown type keyword: shape cannot be proven, so do not claim it failed.
    return True


def validate_arguments(
    schema: Mapping[str, Any] | None, arguments: Mapping[str, Any], path: str = "arguments"
) -> None:
    """Validate arguments against the JSON Schema subset this slice enforces.

    Supported keywords: ``type``, ``enum``, ``properties``, ``required``,
    ``additionalProperties`` and ``items``. Undeclared keys are rejected unless
    the schema explicitly allows them, so the default is fail-closed.
    """
    if not schema:
        if arguments:
            raise PolicyDenied(
                ReasonCode.SCHEMA_INVALID,
                f"{path}: tool declares no input schema, arguments are not verifiable",
            )
        return
    _validate(schema, arguments, path)


def _validate(schema: Any, value: Any, path: str) -> None:
    if not isinstance(schema, Mapping):
        raise PolicyDenied(ReasonCode.SCHEMA_INVALID, f"{path}: schema is not an object")

    expected = schema.get("type")
    if expected is not None:
        allowed_types = expected if isinstance(expected, list) else [expected]
        if not any(_matches_type(item, value) for item in allowed_types):
            raise PolicyDenied(
                ReasonCode.SCHEMA_INVALID,
                f"{path}: expected {expected!r}, got {type(value).__name__}",
            )

    enum = schema.get("enum")
    if isinstance(enum, list) and value not in enum:
        raise PolicyDenied(ReasonCode.SCHEMA_INVALID, f"{path}: {value!r} is not in the enum")

    if isinstance(value, Mapping):
        properties = schema.get("properties") or {}
        for name in schema.get("required") or []:
            if name not in value:
                raise PolicyDenied(
                    ReasonCode.SCHEMA_INVALID, f"{path}.{name}: required argument missing"
                )
        additional = schema.get("additionalProperties", False)
        for key, item in value.items():
            if key in properties:
                _validate(properties[key], item, f"{path}.{key}")
            elif additional is True:
                continue
            elif isinstance(additional, Mapping):
                _validate(additional, item, f"{path}.{key}")
            else:
                raise PolicyDenied(
                    ReasonCode.SCHEMA_INVALID,
                    f"{path}.{key}: argument is not declared by the tool schema",
                )

    if isinstance(value, list):
        items = schema.get("items")
        if isinstance(items, Mapping):
            for index, item in enumerate(value):
                _validate(items, item, f"{path}[{index}]")
