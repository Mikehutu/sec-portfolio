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
from urllib.parse import unquote

ALLOW = "ALLOW"
DENY = "DENY"

SECRETS_GRANT = "secrets:read"

#: Reserved identity for a request that named no identity. It cannot be
#: registered, so such a request always hits the unknown-identity deny path.
UNIDENTIFIED = "<unidentified>"

SECRET_KEY_RE = re.compile(
    r"secret|token|password|passwd|key|credential|cookie|authorization|bearer"
    r"|x[-_]?auth|(?<![a-z0-9])auth(?![a-z0-9])",
    re.IGNORECASE,
)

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
_FILE_SCHEME_RE = re.compile(r"^file:", re.IGNORECASE)
_NETWORK_SCHEME_RE = re.compile(r"^(?:https?|wss?|ftp)://", re.IGNORECASE)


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
    """Hash of the call arguments, stable across key order.

    An argument tree that cannot be serialised (for example nesting beyond the
    interpreter's recursion limit) still yields a stable sentinel hash, so the
    audit record for a denied call is always written.
    """
    if arguments is None:
        return None
    try:
        payload = canonical_json(arguments)
    except (TypeError, ValueError, RecursionError):
        payload = "<unserialisable arguments>"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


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
        if policy.identity == UNIDENTIFIED:
            raise ValueError(f"{UNIDENTIFIED!r} is reserved and cannot be registered")
        self._policies[policy.identity] = policy

    def get(self, identity: str) -> Policy:
        if not isinstance(identity, str):
            raise PolicyDenied(ReasonCode.TOOL_NOT_ALLOWED, "unknown identity")
        try:
            return self._policies[identity]
        except (KeyError, TypeError):
            raise PolicyDenied(ReasonCode.TOOL_NOT_ALLOWED, "unknown identity") from None

    def __contains__(self, identity: object) -> bool:
        return identity in self._policies

    def __len__(self) -> int:
        return len(self._policies)


def _walk(value: Any, parent_key: str = "") -> Iterator[tuple[str, Any]]:
    """Yield every ``(key, value)`` pair in a nested argument structure, including list items."""
    if isinstance(value, Mapping):
        for key, item in value.items():
            key_str = str(key)
            yield key_str, item
            yield from _walk(item, key_str)
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            elem_key = f"{parent_key}[{index}]" if parent_key else f"[{index}]"
            if isinstance(item, (Mapping, list, tuple)):
                yield from _walk(item, elem_key)
            else:
                yield elem_key, item


def _decode_percent(text: str) -> str:
    """Decode percent-escapes until the string stops changing.

    A tool may percent-decode its argument before using it as a path, so the
    guard must see the path the string names rather than the literal ``%2e``
    characters. Decoding only widens what a string names, so it can never turn
    an escaping path into a contained one. The loop is bounded: input nested
    deeper than this is a declared limitation, not an escape hatch.
    """
    for _ in range(4):
        decoded = unquote(text)
        if decoded == text:
            return text
        text = decoded
    return text


def _outside_workspace(root: Path, value: str) -> bool:
    """True when ``value`` denotes a filesystem path outside ``root``.

    ``file:`` URIs are filesystem reads in every RFC 8089 spelling — ``file:/x``,
    ``file:///x``, ``file://localhost/x`` and ``file://host/x`` — so they are
    normalised to the local path they name before the containment check. A URI
    with any other scheme (``http``, ``https``, …) is a network URL, not a
    filesystem path, and is left to the tool. A path that cannot be resolved is
    treated as outside: it cannot be proven inside.
    """
    text = value.strip()
    if not text:
        return False
    # A tool may percent-decode its argument before interpreting it, so scheme
    # classification must run on the string the tool would act on, not on the
    # literal escapes. Decoding first closes the `%66ile:///etc/passwd` gap where
    # the encoded spelling dodged the scheme check and then normalised to a
    # relative path under the workspace root. Stripping again afterwards closes
    # the `%20/etc/passwd` variant, where decoding introduces leading whitespace
    # that defeats the absolute-path test.
    text = _decode_percent(text).strip()
    if not text:
        return False
    if _DRIVE_PATH_RE.match(text):
        return True  # a Windows absolute path is outside a POSIX workspace root
    if _NETWORK_SCHEME_RE.match(text):
        return False  # network URL: not a filesystem read
    file_scheme = _FILE_SCHEME_RE.match(text)
    if file_scheme is not None:
        remainder = text[file_scheme.end() :]
        if remainder.startswith("//"):
            remainder = remainder[2:]
            slash = remainder.find("/")
            host = remainder[:slash] if slash >= 0 else remainder
            remainder = remainder[slash:] if slash >= 0 else "/"
            if host.lower() not in ("", "localhost"):
                return True  # a remote file URI cannot be proven local
        path = remainder or "/"
        if not path.startswith(("/", "~")):
            # `file:etc/passwd` names a path relative to the tool's CWD, not to
            # the workspace root, so it cannot be proven contained.
            return True
    else:
        path = text

    # A tool may percent-decode its argument and may treat ``\`` as a path
    # separator, so both spellings are normalised before the containment check:
    # an encoded or backslash traversal names the same escaping path.
    path = path.replace("\\", "/")
    if file_scheme is None and not (path.startswith(("/", "~", ".")) or "/" in path):
        # A bare token such as "notes.txt" is allowed unless it names a symlink
        # inside workspace_root that resolves outside the workspace.
        try:
            bare = root / path
            if not bare.is_symlink():
                return False
            resolved_bare = bare.resolve()
        except (OSError, RuntimeError, ValueError):
            return True
        return resolved_bare != root and not resolved_bare.is_relative_to(root)
    if _DRIVE_PATH_RE.match(path.lstrip("/")):
        return True  # file:///C:/... names a Windows path, outside this root
    candidate = Path(path).expanduser()
    if not candidate.is_absolute():
        candidate = root / candidate
    try:
        resolved = candidate.resolve()
    except (OSError, RuntimeError, ValueError):
        return True  # unresolvable (e.g. embedded NUL): cannot be proven inside
    return resolved != root and not resolved.is_relative_to(root)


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
        if isinstance(value, str) and _outside_workspace(policy.workspace_root, value):
            raise PolicyDenied(
                ReasonCode.PRIV_ESCALATION,
                f"argument {key!r} resolves outside the workspace",
            )

    for key, value in _walk(arguments):
        if key.lower() in SHELL_ARG_KEYS:
            raise PolicyDenied(
                ReasonCode.PRIV_ESCALATION, f"argument {key!r} asks for shell execution"
            )
        if isinstance(value, str) and _is_shell_name(value):
            raise PolicyDenied(
                ReasonCode.PRIV_ESCALATION,
                f"argument {key!r} names a shell interpreter",
            )

    if SECRETS_GRANT not in policy.allowed_tools:
        for key, _ in _walk(arguments):
            if SECRET_KEY_RE.search(key):
                raise PolicyDenied(
                    ReasonCode.PRIV_ESCALATION,
                    f"argument {key!r} requests credential material and {tool_name!r} "
                    f"lacks the {SECRETS_GRANT} grant",
                )


def _json_equal(left: Any, right: Any) -> bool:
    """Recursive JSON equality keeping ``bool`` and ``int`` disjoint at every depth."""
    if isinstance(left, bool) or isinstance(right, bool):
        return left is right
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(
            _json_equal(a, b) for a, b in zip(left, right, strict=True)
        )
    if isinstance(left, Mapping) and isinstance(right, Mapping):
        return set(left.keys()) == set(right.keys()) and all(
            _json_equal(left[k], right[k]) for k in left
        )
    return bool(left == right)


def _enum_contains(enum: list[Any], value: Any) -> bool:
    """JSON Schema ``enum`` membership with JSON's type discipline."""
    return any(_json_equal(candidate, value) for candidate in enum)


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
    if isinstance(enum, list) and not _enum_contains(enum, value):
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
