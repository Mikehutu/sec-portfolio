"""Deterministic IOC extraction and precise YARA rule generation.

No sample is ever executed: this module reads bytes/text and emits structured
indicators and YARA rule source.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

_IPV4_RE = re.compile(r"(?<![0-9.])(\d{1,3}(?:\.\d{1,3}){3})(?![0-9.])")
_SHA256_RE = re.compile(r"(?<![0-9a-fA-F])([0-9a-fA-F]{64})(?![0-9a-fA-F])")
_MD5_RE = re.compile(r"(?<![0-9a-fA-F])([0-9a-fA-F]{32})(?![0-9a-fA-F])")
_WIN_PATH_RE = re.compile(r"(?<![A-Za-z0-9_])([A-Za-z]:\\(?:[^\s\"'<>|*?\x00-\x1f]+))")
_REG_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_])("
    r"(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS|HKEY_CURRENT_CONFIG|"
    r"HKLM|HKCU|HKCR|HKU|HKCC)\\[^\s\"'<>|*?\x00-\x1f]+)"
)
_MUTEX_RE = re.compile(
    r"(?<![A-Za-z0-9_\\])((?:Global|Local)\\[A-Za-z0-9_.\-]{3,120})(?![A-Za-z0-9_.\-\\])"
)
_URL_RE = re.compile(
    r"https?://(?:[^/\s@\"'<>]+@)?([a-zA-Z0-9.-]+)(?::\d+)?(?:/[^\s\"'<>]*)?",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_DOMAIN_RE = re.compile(
    r"(?<![A-Za-z0-9_@\\/-])([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+)(?![A-Za-z0-9_-])"
)
_PURE_HEX_RE = re.compile(r"^[0-9a-fA-F]{8,64}$")

# File extensions that look syntactically like domains when extracted from paths/logs.
_FILE_EXTENSIONS = frozenset(
    {
        "exe",
        "dll",
        "sys",
        "bat",
        "ps1",
        "py",
        "txt",
        "log",
        "json",
        "jsonl",
        "bin",
        "dat",
        "tmp",
        "zip",
        "tar",
        "gz",
        "pdf",
        "doc",
        "docx",
        "ini",
        "cfg",
        "conf",
        "yml",
        "yaml",
        "yar",
        "yara",
        "xml",
        "csv",
        "sh",
        "so",
        "elf",
        "msi",
    }
)


class RuleTooWeak(ValueError):
    """Raised when fewer than two usable strings meet the minimum length requirement."""


@dataclass
class IOCs:
    """Typed, deduplicated indicators extracted deterministically from text."""

    ipv4: set[str] = field(default_factory=set)
    internal: set[str] = field(default_factory=set)
    ipv4_tags: dict[str, str] = field(default_factory=dict)
    domain: set[str] = field(default_factory=set)
    sha256: set[str] = field(default_factory=set)
    md5: set[str] = field(default_factory=set)
    win_path: set[str] = field(default_factory=set)
    registry_key: set[str] = field(default_factory=set)
    mutex: set[str] = field(default_factory=set)

    def to_dict(self) -> dict[str, object]:
        return {
            "ipv4": sorted(self.ipv4),
            "internal": sorted(self.internal),
            "ipv4_tags": dict(sorted(self.ipv4_tags.items())),
            "domain": sorted(self.domain),
            "sha256": sorted(self.sha256),
            "md5": sorted(self.md5),
            "win_path": sorted(self.win_path),
            "registry_key": sorted(self.registry_key),
            "mutex": sorted(self.mutex),
        }


def _strip_trailing_punct(value: str) -> str:
    return value.rstrip(".,;:)]}>")


_INTERNAL_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("0.0.0.0/8"),
)


def _is_internal_ipv4(addr: ipaddress.IPv4Address) -> bool:
    return any(addr in net for net in _INTERNAL_NETWORKS)


def extract_iocs(text: str) -> IOCs:
    """Extract typed IOC sets from ``text`` deterministically without network or LLM calls."""
    iocs = IOCs()

    for match in _IPV4_RE.finditer(text):
        raw = match.group(1)
        try:
            addr = ipaddress.IPv4Address(raw)
        except ipaddress.AddressValueError:
            continue
        canonical = str(addr)
        if _is_internal_ipv4(addr):
            iocs.internal.add(canonical)
            iocs.ipv4_tags[canonical] = "internal"
        else:
            iocs.ipv4.add(canonical)
            iocs.ipv4_tags[canonical] = "external"

    for match in _SHA256_RE.finditer(text):
        iocs.sha256.add(match.group(1).lower())

    for match in _MD5_RE.finditer(text):
        iocs.md5.add(match.group(1).lower())

    for match in _WIN_PATH_RE.finditer(text):
        cleaned = _strip_trailing_punct(match.group(1))
        if len(cleaned) >= 4:
            iocs.win_path.add(cleaned)

    for match in _REG_KEY_RE.finditer(text):
        cleaned = _strip_trailing_punct(match.group(1))
        if len(cleaned) >= 6:
            iocs.registry_key.add(cleaned)

    # Mask Windows paths and registry keys before scanning mutexes so path segments
    # such as AppData\Local\Temp are never mistaken for named kernel mutexes.
    mutex_text = _WIN_PATH_RE.sub(" ", text)
    mutex_text = _REG_KEY_RE.sub(" ", mutex_text)
    for match in _MUTEX_RE.finditer(mutex_text):
        cleaned = _strip_trailing_punct(match.group(1))
        iocs.mutex.add(cleaned)

    # Extract hostnames from http(s) URLs before masking them so URL paths and
    # leading slashes never drop or truncate the domain label.
    for match in _URL_RE.finditer(text):
        host = match.group(1).strip(".").lower()
        if "." not in host:
            continue
        try:
            ipaddress.IPv4Address(host)
            continue
        except ipaddress.AddressValueError:
            pass
        tld = host.rsplit(".", 1)[-1]
        if not tld.isdigit() and len(tld) >= 2 and tld not in _FILE_EXTENSIONS:
            iocs.domain.add(host)

    # Mask extracted URLs, emails, paths, registry keys, and mutexes before scanning bare
    # domains so filenames or email addresses do not pollute or truncate the domain set.
    scrubbed = _URL_RE.sub(" ", text)
    scrubbed = _EMAIL_RE.sub(" ", scrubbed)
    scrubbed = _WIN_PATH_RE.sub(" ", scrubbed)
    scrubbed = _REG_KEY_RE.sub(" ", scrubbed)
    scrubbed = _MUTEX_RE.sub(" ", scrubbed)
    for match in _DOMAIN_RE.finditer(scrubbed):
        candidate = match.group(1).lower()
        tld = candidate.rsplit(".", 1)[-1]
        if tld.isdigit() or len(tld) < 2 or tld in _FILE_EXTENSIONS:
            continue
        iocs.domain.add(candidate)

    return iocs


def _escape_yara_string(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _rule_suffix(sample_sha256: str) -> str:
    if not isinstance(sample_sha256, str):
        raise ValueError("sample_sha256 must be a hexadecimal string")
    cleaned = sample_sha256.strip()
    if not _PURE_HEX_RE.match(cleaned):
        raise ValueError("sample_sha256 must be 8 to 64 hexadecimal characters with no other text")
    return cleaned.lower()[:8]


def _collect_rule_strings(iocs: IOCs, min_string_len: int) -> list[tuple[str, str]]:
    """Return deterministic ``(literal, modifiers)`` pairs meeting ``min_string_len``."""
    ordered: list[tuple[str, str]] = []
    seen: set[str] = set()
    groups: tuple[tuple[set[str], str], ...] = (
        (iocs.mutex, "ascii wide"),
        (iocs.registry_key, "ascii wide"),
        (iocs.win_path, "ascii wide"),
        (iocs.domain, "ascii wide nocase"),
        (iocs.ipv4, "ascii"),
    )
    for bucket, modifiers in groups:
        for item in sorted(bucket):
            if len(item) < min_string_len:
                continue
            if any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in item):
                continue
            if item in seen:
                continue
            seen.add(item)
            ordered.append((item, modifiers))
    return ordered


def build_yara(
    iocs: IOCs,
    sample_sha256: str,
    min_string_len: int = 4,
    *,
    is_pe: bool | None = None,
) -> str:
    """Build a precise YARA rule from extracted ``iocs``.

    Raises :class:`RuleTooWeak` when fewer than two usable strings of at least
    ``min_string_len`` bytes are available. Includes the MZ header guard
    (``uint16(0) == 0x5A4D``) when the sample is a PE (defaulting to True when
    Windows indicators are present or ``is_pe=True``).
    """
    if min_string_len < 1:
        raise ValueError("min_string_len must be at least 1")
    suffix = _rule_suffix(sample_sha256)
    candidates = _collect_rule_strings(iocs, min_string_len)
    if len(candidates) < 2:
        raise RuleTooWeak(
            f"need at least 2 strings of length >= {min_string_len}; found {len(candidates)}"
        )

    pe_guard = (
        bool(iocs.win_path or iocs.registry_key or iocs.mutex) if is_pe is None else bool(is_pe)
    )
    string_lines: list[str] = []
    for idx, (literal, modifiers) in enumerate(candidates):
        string_lines.append(f'        $s{idx} = "{_escape_yara_string(literal)}" {modifiers}')

    condition = "uint16(0) == 0x5A4D and all of ($s*)" if pe_guard else "all of ($s*)"
    ref = _escape_yara_string(sample_sha256.strip().lower())
    lines = [
        f"rule SECPORT_{suffix} {{",
        "    meta:",
        '        author = "sec-portfolio"',
        f'        reference = "{ref}"',
        "    strings:",
        *string_lines,
        "    condition:",
        f"        {condition}",
        "}",
    ]
    return "\n".join(lines) + "\n"
