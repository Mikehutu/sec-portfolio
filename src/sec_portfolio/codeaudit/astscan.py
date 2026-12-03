"""AST-based scan of Python source: import provenance and named dangerous calls.

The scan is structural, never textual: ``ast.parse`` yields ``Import``,
``ImportFrom`` and ``Call`` nodes, and every decision is made on those nodes. A
module is classified as ``stdlib``, ``declared``, ``allowlisted`` or
``hallucinated``; a ``hallucinated`` result means "not declared or allowlisted
here", never "does not exist" — there is no PyPI lookup in this package.

Contract and limits: src/sec_portfolio/codeaudit/README.md.
"""

from __future__ import annotations

import ast
import re
import sys
from collections.abc import Sequence, Set
from dataclasses import dataclass
from pathlib import Path

STDLIB = "stdlib"
DECLARED = "declared"
ALLOWLISTED = "allowlisted"
HALLUCINATED = "hallucinated"

CLASSIFICATIONS: tuple[str, ...] = (STDLIB, DECLARED, ALLOWLISTED, HALLUCINATED)

HALLUCINATED_DEP = "HALLUCINATED-DEP"
DANGEROUS_CALL = "DANGEROUS-CALL"
SHELL_TRUE = "SHELL-TRUE"
UNSAFE_YAML = "UNSAFE-YAML"
PICKLE_LOAD = "PICKLE-LOAD"

RULE_IDS: tuple[str, ...] = (
    HALLUCINATED_DEP,
    DANGEROUS_CALL,
    SHELL_TRUE,
    UNSAFE_YAML,
    PICKLE_LOAD,
)

#: Dotted call names that are always reported, with rule ID, severity and message.
#: These are string keys matched against resolved AST call targets; the code they
#: name is never executed by this module.
_CALL_RULES: dict[str, tuple[str, str, str]] = {
    "eval": (DANGEROUS_CALL, "high", "eval() executes arbitrary code"),
    "builtins.eval": (DANGEROUS_CALL, "high", "eval() executes arbitrary code"),
    "exec": (DANGEROUS_CALL, "high", "exec() executes arbitrary code"),
    "builtins.exec": (DANGEROUS_CALL, "high", "exec() executes arbitrary code"),
    "compile": (DANGEROUS_CALL, "high", "compile() builds an executable code object"),
    "builtins.compile": (DANGEROUS_CALL, "high", "compile() builds an executable code object"),
    "os.system": (DANGEROUS_CALL, "high", "os.system() hands the command to a shell"),
    "tempfile.mktemp": (
        DANGEROUS_CALL,
        "medium",
        "tempfile.mktemp() is race-prone; use tempfile.mkstemp()",
    ),
    "pickle.loads": (PICKLE_LOAD, "high", "pickle.loads() deserialises untrusted data"),
}

_SUBPROCESS_PREFIX = "subprocess."
_YAML_LOAD = "yaml.load"
_YAML_UNSAFE_LOAD = "yaml.unsafe_load"
_SAFE_YAML_LOADERS = frozenset({"yaml.SafeLoader", "yaml.CSafeLoader"})
_STAR_IMPORT_SYMBOLS: dict[str, dict[str, str]] = {
    "os": {"system": "os.system"},
    "pickle": {"loads": "pickle.loads"},
    "tempfile": {"mktemp": "tempfile.mktemp"},
    "yaml": {
        "load": "yaml.load",
        "unsafe_load": "yaml.unsafe_load",
        "SafeLoader": "yaml.SafeLoader",
        "CSafeLoader": "yaml.CSafeLoader",
    },
    "subprocess": {
        "run": "subprocess.run",
        "Popen": "subprocess.Popen",
        "call": "subprocess.call",
        "check_call": "subprocess.check_call",
        "check_output": "subprocess.check_output",
    },
}

#: Splits a declared entry into its name: extras, specifiers and environment
#: markers are dropped (``pydantic[email]>=2.7`` -> ``pydantic``).
_ENTRY_SPLIT = re.compile(r"[\[<>=!~;(\s]")


@dataclass(frozen=True)
class Finding:
    """One rule violation at a source location."""

    rule_id: str
    severity: str
    path: str
    line: int
    message: str


@dataclass(frozen=True)
class ImportRecord:
    """One imported top-level module and the trust decision made about it."""

    module: str
    classification: str
    line: int


@dataclass(frozen=True)
class AuditReport:
    """Result of auditing one source file."""

    findings: list[Finding]
    imports: list[ImportRecord]

    @property
    def clean(self) -> bool:
        """True when the audit produced no findings."""
        return not self.findings


def normalise_distribution(name: str) -> str:
    """Reduce a declared/allowlisted entry to a comparable import name.

    Extras, version specifiers and markers are stripped, the name is lowercased
    and ``-`` becomes ``_``. Distribution names that differ from their import
    name (``PyYAML`` vs ``yaml``) are *not* resolved; see the README.
    """
    return _ENTRY_SPLIT.split(name.strip(), maxsplit=1)[0].lower().replace("-", "_")


def audit_source(
    path: Path,
    declared: Sequence[str],
    allowlist: Set[str],
) -> AuditReport:
    """Audit one Python source file.

    ``declared`` holds the project's dependency entries; ``allowlist`` holds
    packages reviewed elsewhere. Both are normalised before comparison. A
    ``SyntaxError`` in the target file propagates: an unparseable file is a
    failure to report, not a clean result.
    """
    source_path = Path(path)
    tree = ast.parse(
        source_path.read_text(encoding="utf-8"),
        filename=str(source_path),
    )

    declared_names = {normalise_distribution(entry) for entry in declared}
    allowlisted_names = {normalise_distribution(entry) for entry in allowlist}

    imports, dep_findings = _scan_imports(tree, str(source_path), declared_names, allowlisted_names)
    call_findings = _scan_calls(tree, str(source_path))

    findings = sorted(
        dep_findings + call_findings,
        key=lambda finding: (finding.line, finding.rule_id, finding.message),
    )
    return AuditReport(findings=findings, imports=imports)


def _import_nodes(tree: ast.Module) -> list[ast.Import | ast.ImportFrom]:
    nodes = [node for node in ast.walk(tree) if isinstance(node, (ast.Import, ast.ImportFrom))]
    return sorted(nodes, key=lambda node: (node.lineno, node.col_offset))


def _call_nodes(tree: ast.Module) -> list[ast.Call]:
    nodes = [node for node in ast.walk(tree) if isinstance(node, ast.Call)]
    return sorted(nodes, key=lambda node: (node.lineno, node.col_offset))


def _classify(module: str, declared: Set[str], allowlist: Set[str]) -> str:
    if module in sys.stdlib_module_names:
        return STDLIB
    if module in declared:
        return DECLARED
    if module in allowlist:
        return ALLOWLISTED
    return HALLUCINATED


def _scan_imports(
    tree: ast.Module,
    path: str,
    declared: Set[str],
    allowlist: Set[str],
) -> tuple[list[ImportRecord], list[Finding]]:
    records: list[ImportRecord] = []
    seen_modules: set[str] = set()
    findings: list[Finding] = []

    for node in _import_nodes(tree):
        for module in _imported_modules(node):
            classification = _classify(module, declared, allowlist)
            if module not in seen_modules:
                seen_modules.add(module)
                records.append(
                    ImportRecord(module=module, classification=classification, line=node.lineno)
                )
            if classification == HALLUCINATED:
                findings.append(
                    Finding(
                        rule_id=HALLUCINATED_DEP,
                        severity="high",
                        path=path,
                        line=node.lineno,
                        message=(
                            f"{module} is not declared or allowlisted in this project; "
                            "the import is unreviewed (offline check: this does not "
                            "prove the package is absent from an index)"
                        ),
                    )
                )
    return records, findings


def _imported_modules(node: ast.Import | ast.ImportFrom) -> list[str]:
    """Top-level module names named by one import statement, deduplicated."""
    if isinstance(node, ast.ImportFrom):
        # A relative import targets a module inside this project, so there is no
        # third-party trust decision to make.
        if node.level or node.module is None:
            return []
        return [node.module.split(".")[0]]

    modules: list[str] = []
    for alias in node.names:
        top_level = alias.name.split(".")[0]
        if top_level not in modules:
            modules.append(top_level)
    return modules


def _apply_import(node: ast.Import | ast.ImportFrom, aliases: dict[str, str]) -> None:
    if isinstance(node, ast.Import):
        for alias in node.names:
            if alias.asname:
                aliases[alias.asname] = alias.name
            else:
                top_level = alias.name.split(".")[0]
                aliases[top_level] = top_level
    elif isinstance(node, ast.ImportFrom):
        if node.level or node.module is None:
            return
        for alias in node.names:
            if alias.name == "*":
                aliases.update(_STAR_IMPORT_SYMBOLS.get(node.module, {}))
                continue
            aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"


def _dotted_name(node: ast.expr) -> str | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    parts.append(node.id)
    return ".".join(reversed(parts))


def _resolve(node: ast.expr, aliases: dict[str, str]) -> str | None:
    """Resolve a call target to the module it actually refers to."""
    name = _dotted_name(node)
    if name is None:
        return None
    root, _, rest = name.partition(".")
    origin = aliases.get(root, root)
    return f"{origin}.{rest}" if rest else origin


def _keyword_true(call: ast.Call, keyword: str) -> bool:
    for item in call.keywords:
        if item.arg != keyword:
            continue
        return isinstance(item.value, ast.Constant) and bool(item.value.value)
    return False


def _yaml_loader_is_safe(call: ast.Call, aliases: dict[str, str]) -> bool:
    for item in call.keywords:
        if item.arg != "Loader":
            continue
        resolved = _resolve(item.value, aliases)
        return resolved in _SAFE_YAML_LOADERS
    return False


def _scan_calls(tree: ast.Module, path: str) -> list[Finding]:
    """Walk the AST with lexical scope isolation so imports in one function cannot hide another."""
    findings: list[Finding] = []

    def visit_block(stmts: Sequence[ast.stmt], aliases: dict[str, str]) -> None:
        # First pass within this scope records non-nested imports so forward calls resolve,
        # while child scopes (functions/classes) copy ``aliases`` independently.
        for stmt in stmts:
            if isinstance(stmt, (ast.Import, ast.ImportFrom)):
                _apply_import(stmt, aliases)
        for stmt in stmts:
            visit_node(stmt, aliases)

    def visit_node(node: ast.AST, aliases: dict[str, str]) -> None:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            _apply_import(node, aliases)
            return
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for dec in node.decorator_list:
                visit_node(dec, aliases)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for default in (*node.args.defaults, *node.args.kw_defaults):
                    if default is not None:
                        visit_node(default, aliases)
            else:
                for base in node.bases:
                    visit_node(base, aliases)
                for kw in node.keywords:
                    visit_node(kw.value, aliases)
            visit_block(node.body, dict(aliases))
            return
        if isinstance(node, ast.Call):
            target = _resolve(node.func, aliases)
            if target is not None:
                finding = _call_finding(target, node, path, aliases)
                if finding is not None:
                    findings.append(finding)
        for child in ast.iter_child_nodes(node):
            visit_node(child, aliases)

    visit_block(tree.body, {})
    return findings


def _call_finding(
    target: str, call: ast.Call, path: str, aliases: dict[str, str]
) -> Finding | None:
    if target in _CALL_RULES:
        rule_id, severity, message = _CALL_RULES[target]
        return Finding(
            rule_id=rule_id,
            severity=severity,
            path=path,
            line=call.lineno,
            message=f"{target}(): {message}",
        )

    if target.startswith(_SUBPROCESS_PREFIX) and _keyword_true(call, "shell"):
        return Finding(
            rule_id=SHELL_TRUE,
            severity="high",
            path=path,
            line=call.lineno,
            message=f"{target}(shell=True) passes the command to a shell",
        )

    if target == _YAML_UNSAFE_LOAD:
        return Finding(
            rule_id=UNSAFE_YAML,
            severity="high",
            path=path,
            line=call.lineno,
            message=f"{target}() can construct arbitrary objects",
        )

    if target == _YAML_LOAD and not _yaml_loader_is_safe(call, aliases):
        return Finding(
            rule_id=UNSAFE_YAML,
            severity="high",
            path=path,
            line=call.lineno,
            message=f"{target}() without a SafeLoader can construct arbitrary objects",
        )

    return None
