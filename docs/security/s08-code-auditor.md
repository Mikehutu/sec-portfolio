<!-- harness-stamp: e76d9393c937718433325c4be690ca89271aa72114c65a110d01a664579d9b5e version: 0.27.0 validated=e9a7982 -->

# Security Audit Report: `s08-code-auditor`

- **Branch**: `slice/s08-code-auditor`
- **Verdict**: **PASS**
- **Status**: PASSED (Safe to merge)

## 1. Static Secret Scan
- ✅ Zero hardcoded secrets, credentials, or private keys detected.

## 2. Static Code Safety Patterns
- ⚠️ **WARNING**: Suspicious pattern (Insecure Eval/Exec): +    "eval": (DANGEROUS_CALL, "high", "eval() executes arbitrary code"),
- ⚠️ **WARNING**: Suspicious pattern (Insecure Eval/Exec): +    "exec": (DANGEROUS_CALL, "high", "exec() executes arbitrary code"),
- ⚠️ **WARNING**: Suspicious pattern (OS System Call): +    "os.system": (DANGEROUS_CALL, "high", "os.system() hands the command to a s
- ⚠️ **WARNING**: Suspicious pattern (Unsafe Pickle Deserialization): +    "pickle.loads": (PICKLE_LOAD, "high", "pickle.loads() deserialises untruste
- ⚠️ **WARNING**: Suspicious pattern (Insecure Eval/Exec): +    eval(user_input)  # deliberate: the auditor must flag this
- ⚠️ **WARNING**: Suspicious pattern (Unsafe Shell Execution): +    subprocess.run(user_input, shell=True)  # deliberate: the auditor must flag
- ⚠️ **WARNING**: Suspicious pattern (Unsafe Pickle Deserialization): +    pickle.loads(data)  # deliberate: the auditor must flag this
- ⚠️ **WARNING**: Suspicious pattern (Insecure Eval/Exec): +    assert report.findings[0].line == _line_of(path, "eval(")
- ⚠️ **WARNING**: Suspicious pattern (Insecure Eval/Exec): +@pytest.mark.parametrize("construct", ["eval(", "exec(", "compile("])
- ⚠️ **WARNING**: Suspicious pattern (Unsafe Pickle Deserialization): +    assert report.findings[0].line == _line_of(path, "pickle.loads(")
- ⚠️ **WARNING**: Suspicious pattern (Insecure Eval/Exec): +    source = "import subprocess\n\n\ndef f(x):\n    eval(x)\n    subprocess.run
- ⚠️ **WARNING**: Suspicious pattern (Unsafe Shell Execution): +    source = "import subprocess\n\n\ndef f(x):\n    eval(x)\n    subprocess.run

## 3. LLM Security Review Findings

Security audit — s08-code-auditor, diff only (no repo exploration, no test run).

Context note: injected fabric entries concern unrelated research/ADR rows; none cover this slice, so the review is made purely from the diff.

FINDINGS:

- MEDIUM src/sec_portfolio/codeaudit/astscan.py:293 (inside `_yaml_loader_is_safe`) — `return loader.rsplit(".", 1)[-1] in _SAFE_YAML_LOADERS` — the loader is judged by the last dotted name only, so `yaml.load(data, Loader=evil.SafeLoader)` (a class named `SafeLoader` from any module, e.g. an `UnsafeLoader` subclass) is accepted as safe and no `UNSAFE-YAML` finding is raised. The README rule table claims the control fires on "`yaml.load` or `yaml.unsafe_load` without `SafeLoader`/`CSafeLoader`", which the name-only match does not actually enforce. Detector false negative, not an execution risk in this package.

- MEDIUM src/sec_portfolio/codeaudit/astscan.py:271 (inside `_keyword_true`) — `return isinstance(item.value, ast.Constant) and item.value.value is True` — only a literal `True` constant counts. `subprocess.run(cmd, shell=1)`, `shell=flag`, `shell=not False` are truthy in Python and do hand the command to a shell, but produce no `SHELL-TRUE` finding, contradicting the README's "any `subprocess.*` call with `shell=True`".

- LOW src/sec_portfolio/codeaudit/astscan.py:249 (inside `_alias_map`) — `if alias.name == "*": continue` — a star import is dropped from the alias map, so `from os import *` followed by `system(cmd)` resolves to bare `system`, misses `_CALL_RULES`, and yields no `DANGEROUS-CALL`. Gap is not disclosed in the README's "What this does not prove" list.

- LOW src/sec_portfolio/codeaudit/astscan.py:139 — `tree = ast.parse(` — adversarial deeply nested source raises `RecursionError`/`MemoryError` that `__main__.main` does not catch (it handles only `OSError`), so the CLI exits with a traceback instead of the documented code 2. Robustness only; the audited file is parsed, never compiled or executed.

Scope notes: diff is complete, not truncated. No scope gap to record.

Explicitly clean in this diff:

- No command/SQL/template/prompt injection: the audited source is only handed to `ast.parse`; no `eval`, `exec`, `compile`, `subprocess` or shell invocation exists in the package's own code paths.
- No insecure deserialisation in the package: `pickle.loads` and `yaml.load` appear only as rule strings in `_CALL_RULES` and as inert fixtures that the tests parse, never import or execute.
- No hardcoded secrets, keys, tokens or credentials anywhere in the diff, including fixtures.
- No access-control or auth surface — the package exposes no network, file-write or privilege boundary; the CLI path argument is operator-supplied, which is the intended contract for a local audit tool.
- No new runtime dependency (stdlib `ast`, `re`, `sys`, `argparse`, `json`, `datetime`, `pathlib` only).

Verdict rationale: the two MEDIUM items are false negatives in a static *detector*, not exploitable flaws introduced into the codebase — the tool never runs the code it inspects, ships no secret, and opens no external surface. They matter only if `codeaudit` is later wired as a blocking CI gate; if that is the intent, the `Loader=` name-only match should be raised to HIGH before wiring. As the diff stands, no CRITICAL or HIGH risk is present.

VERDICT: PASS

session_id: local-941278f1420e9883f38ab0d9289371ef9467996801e485e9fe6fa9288fe1f337

