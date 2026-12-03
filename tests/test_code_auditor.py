"""Tests for the ``codeaudit`` package.

The fixtures under ``tests/fixtures/audit`` and the inline source strings below
are inert: they are handed to ``ast.parse`` and never imported, compiled or
executed. ``eval``/``pickle``/``shell=True``/``yaml.load`` appear here only as
the constructs the auditor is required to detect.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from sec_portfolio.codeaudit import (
    ALLOWLISTED,
    DANGEROUS_CALL,
    DECLARED,
    HALLUCINATED,
    HALLUCINATED_DEP,
    PICKLE_LOAD,
    SHELL_TRUE,
    STDLIB,
    UNSAFE_YAML,
    audit_source,
    to_cyclonedx,
)
from sec_portfolio.codeaudit.__main__ import main

FIXTURES = Path(__file__).parent / "fixtures" / "audit"
DECLARED_HERE = ["pydantic"]


def _audit(name: str, declared=DECLARED_HERE, allowlist=frozenset()):
    return audit_source(FIXTURES / name, declared, allowlist)


def _line_of(path: Path, needle: str) -> int:
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if needle in line:
            return number
    raise AssertionError(f"{needle!r} not found in {path}")


def _module(tmp_path: Path, source: str, name: str = "sample.py") -> Path:
    path = tmp_path / name
    path.write_text(source, encoding="utf-8")
    return path


def _rule_ids(report) -> list[str]:
    return [finding.rule_id for finding in report.findings]


# --- AC1: hallucinated dependency -------------------------------------------


def test_hallucinated_dependency_is_flagged():
    path = FIXTURES / "hallucinated.py"
    report = _audit("hallucinated.py")

    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.rule_id == HALLUCINATED_DEP
    assert finding.line == _line_of(path, "nonexistent_pkg_xyz")
    assert finding.path.endswith("hallucinated.py")
    assert "nonexistent_pkg_xyz" in finding.message
    assert report.clean is False


def test_hallucinated_import_record_classification():
    report = _audit("hallucinated.py")

    assert [record.module for record in report.imports] == ["nonexistent_pkg_xyz"]
    assert report.imports[0].classification == HALLUCINATED
    assert report.imports[0].line == _line_of(FIXTURES / "hallucinated.py", "nonexistent_pkg_xyz")


def test_hallucinated_message_does_not_claim_nonexistence():
    report = _audit("hallucinated.py")
    message = report.findings[0].message.lower()

    assert "not declared or allowlisted" in message
    assert "does not exist" not in message


# --- AC2: clean fixture ------------------------------------------------------


def test_clean_fixture_is_clean():
    report = _audit("clean.py")

    assert report.findings == []
    assert report.clean is True
    assert {record.classification for record in report.imports} <= {STDLIB, DECLARED}
    assert DECLARED in {record.classification for record in report.imports}


def test_clean_fixture_records_every_import():
    report = _audit("clean.py")
    modules = [record.module for record in report.imports]

    assert modules == ["__future__", "json", "pathlib", "pydantic"]


# --- AC3: dangerous calls ----------------------------------------------------


def test_dangerous_calls_are_flagged():
    path = FIXTURES / "dangerous.py"
    report = _audit("dangerous.py")

    assert _rule_ids(report) == [DANGEROUS_CALL, SHELL_TRUE]
    assert report.findings[0].line == _line_of(path, "eval(")
    assert report.findings[1].line == _line_of(path, "shell=True")
    assert report.clean is False


@pytest.mark.parametrize("construct", ["eval(", "exec(", "compile("])
def test_builtin_dangerous_calls(tmp_path, construct):
    path = _module(tmp_path, f"def f(value):\n    {construct}value)\n")
    report = audit_source(path, [], frozenset())

    assert _rule_ids(report) == [DANGEROUS_CALL]
    assert report.findings[0].line == 2
    assert construct[:-1] in report.findings[0].message


def test_pickle_load_is_flagged():
    path = FIXTURES / "unsafe_deser.py"
    report = _audit("unsafe_deser.py", declared=["pickle", "yaml"])

    assert _rule_ids(report) == [PICKLE_LOAD, UNSAFE_YAML]
    assert report.findings[0].line == _line_of(path, "pickle.loads(")
    assert report.findings[1].line == _line_of(path, "yaml.load(")


def test_yaml_with_safe_loader_is_not_flagged(tmp_path):
    source = "import yaml\n\ndata = yaml.load(stream, Loader=yaml.SafeLoader)\n"
    report = audit_source(_module(tmp_path, source), ["yaml"], frozenset())

    assert report.findings == []


def test_yaml_safe_load_is_not_flagged(tmp_path):
    source = "import yaml\n\ndata = yaml.safe_load(stream)\n"
    report = audit_source(_module(tmp_path, source), ["yaml"], frozenset())

    assert report.findings == []


def test_subprocess_without_shell_is_not_flagged(tmp_path):
    source = "import subprocess\n\nsubprocess.run(['ls', '-l'], check=True)\n"
    report = audit_source(_module(tmp_path, source), ["subprocess"], frozenset())

    assert report.findings == []


def test_tempfile_mktemp_is_flagged(tmp_path):
    source = "import tempfile\n\nname = tempfile.mktemp()\n"
    report = audit_source(_module(tmp_path, source), ["tempfile"], frozenset())

    assert _rule_ids(report) == [DANGEROUS_CALL]
    assert report.findings[0].line == 3


def test_os_system_is_flagged(tmp_path):
    source = "import os\n\nos.system('echo hi')\n"
    report = audit_source(_module(tmp_path, source), ["os"], frozenset())

    assert _rule_ids(report) == [DANGEROUS_CALL]
    assert report.findings[0].line == 3


def test_aliased_subprocess_call_is_flagged(tmp_path):
    source = "import subprocess as sp\n\nsp.run('echo hi', shell=True)\n"
    report = audit_source(_module(tmp_path, source), ["subprocess"], frozenset())

    assert _rule_ids(report) == [SHELL_TRUE]


def test_from_import_alias_is_flagged(tmp_path):
    source = "from pickle import loads as restore\n\nrestore(blob)\n"
    report = audit_source(_module(tmp_path, source), ["pickle"], frozenset())

    assert _rule_ids(report) == [PICKLE_LOAD]
    assert report.imports[0].module == "pickle"
    assert report.imports[0].classification == STDLIB


# --- classification ----------------------------------------------------------


def test_allowlisted_import_is_tagged_allowlisted(tmp_path):
    source = "import requests\n"
    report = audit_source(_module(tmp_path, source), [], frozenset({"requests"}))

    assert report.findings == []
    assert report.imports[0].classification == ALLOWLISTED


def test_declared_names_are_normalised(tmp_path):
    # Extras, specifiers and case are stripped; distribution names that differ
    # from their import name (PyYAML -> yaml) are NOT resolved, by design.
    source = "import pydantic\nimport yaml\n"
    report = audit_source(
        _module(tmp_path, source), ["Pydantic>=2.7", "yaml[cli]>=6.0"], frozenset()
    )

    assert report.findings == []
    assert {record.classification for record in report.imports} == {DECLARED}


def test_distribution_name_mismatch_is_flagged(tmp_path):
    # Documented limitation: ``PyYAML`` is the distribution, ``yaml`` the import.
    # The allowlist is the escape hatch when a name cannot be matched.
    source = "import yaml\n"
    report = audit_source(_module(tmp_path, source), ["PyYAML"], frozenset())

    assert _rule_ids(report) == [HALLUCINATED_DEP]


def test_relative_import_is_not_classified(tmp_path):
    source = "from .sibling import helper\n"
    report = audit_source(_module(tmp_path, source), [], frozenset())

    assert report.findings == []
    assert report.imports == []


def test_findings_are_ordered_by_line(tmp_path):
    source = "import subprocess\n\n\ndef f(x):\n    eval(x)\n    subprocess.run(x, shell=True)\n"
    report = audit_source(_module(tmp_path, source), ["subprocess"], frozenset())

    assert [finding.line for finding in report.findings] == [5, 6]


# --- AC4: SBOM ---------------------------------------------------------------


def test_sbom_components_carry_origin():
    report = _audit("clean.py")
    bom = to_cyclonedx(report, "0.1.0")

    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"]
    assert bom["metadata"]["tools"][0]["name"] == "codeaudit"
    assert bom["metadata"]["tools"][0]["version"] == "0.1.0"
    assert len(bom["components"]) == 1

    component = bom["components"][0]
    assert component["name"] == "pydantic"
    assert component["version"]
    assert component["scope"] == "required"
    origins = {prop["name"]: prop["value"] for prop in component["properties"]}
    assert origins["sec-portfolio:origin"] == DECLARED


def test_sbom_allowlisted_component_is_optional(tmp_path):
    source = "import requests\n"
    report = audit_source(_module(tmp_path, source), [], frozenset({"requests"}))
    bom = to_cyclonedx(report, "0.1.0")

    assert [component["name"] for component in bom["components"]] == ["requests"]
    component = bom["components"][0]
    assert component["scope"] == "optional"
    origins = {prop["name"]: prop["value"] for prop in component["properties"]}
    assert origins["sec-portfolio:origin"] == ALLOWLISTED


def test_sbom_omits_hallucinated_components():
    # Convention: a component exists only when there is a trust decision, so an
    # undeclared import is reported as a finding and never as a component.
    report = _audit("hallucinated.py")
    bom = to_cyclonedx(report, "0.1.0")

    assert bom["components"] == []


def test_sbom_component_per_module_is_deduplicated(tmp_path):
    source = (
        "import json\nimport xml.etree.ElementTree\nfrom xml.sax import parse\nimport pydantic\n"
    )
    report = audit_source(_module(tmp_path, source), ["pydantic"], frozenset())
    bom = to_cyclonedx(report, "0.1.0")

    assert [component["name"] for component in bom["components"]] == ["pydantic"]


# --- CLI ---------------------------------------------------------------------


def test_cli_clean_file_exits_zero(capsys):
    assert main([str(FIXTURES / "clean.py"), "--declared", "pydantic"]) == 0
    out = capsys.readouterr().out
    assert "clean" in out.lower()


def test_cli_flagged_file_exits_one(capsys):
    assert main([str(FIXTURES / "dangerous.py"), "--declared", "subprocess"]) == 1
    out = capsys.readouterr().out
    assert DANGEROUS_CALL in out
    assert SHELL_TRUE in out


def test_cli_json_output_is_parseable(capsys):
    import json

    assert main([str(FIXTURES / "hallucinated.py"), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["clean"] is False
    assert payload["findings"][0]["rule_id"] == HALLUCINATED_DEP


def test_cli_sbom_output_is_cyclonedx(capsys):
    import json

    code = main([str(FIXTURES / "clean.py"), "--declared", "pydantic", "--sbom"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["bomFormat"] == "CycloneDX"
    assert [component["name"] for component in payload["components"]] == ["pydantic"]


def test_cli_missing_file_exits_two(capsys):
    assert main(["/nonexistent/path.py"]) == 2
    assert "cannot read" in capsys.readouterr().out


def test_scoped_imports_do_not_hide_dangerous_calls(tmp_path):
    source = (
        "def a(x):\n"
        "    from pickle import loads\n"
        "    return loads(x)\n\n"
        "def b(y):\n"
        "    from json import loads\n"
        "    return loads(y)\n"
    )
    report = audit_source(_module(tmp_path, source), [], frozenset())
    assert _rule_ids(report) == [PICKLE_LOAD]
    assert report.findings[0].line == 3


def test_yaml_spoofed_loader_unsafe_load_and_truthy_shell_flagged(tmp_path):
    source = (
        "import yaml\n"
        "import evil\n"
        "import subprocess\n"
        "import builtins\n"
        "from os import *\n"
        "yaml.load(data, Loader=evil.SafeLoader)\n"
        "yaml.unsafe_load(data, Loader=yaml.SafeLoader)\n"
        "subprocess.run('id', shell=1)\n"
        "builtins.eval('1')\n"
        "system('id')\n"
    )
    report = audit_source(_module(tmp_path, source), ["yaml", "evil"], frozenset())
    assert _rule_ids(report) == [
        UNSAFE_YAML,
        UNSAFE_YAML,
        SHELL_TRUE,
        DANGEROUS_CALL,
        DANGEROUS_CALL,
    ]


def test_imports_deduplicated_and_cli_syntax_error_exits_two(tmp_path):
    source = "import xml.etree.ElementTree\nfrom xml.sax import parse\n"
    report = audit_source(_module(tmp_path, source), [], frozenset())
    assert [r.module for r in report.imports] == ["xml"]

    bad_syntax = _module(tmp_path, "def broken(:\n", name="broken.py")
    assert main([str(bad_syntax)]) == 2

    bad_utf8 = tmp_path / "binary.py"
    bad_utf8.write_bytes(b"\xff\xfe\x00\x80")
    assert main([str(bad_utf8)]) == 2


def test_dangerous_calls_in_annotations_and_positional_yaml_safe_loader(tmp_path):
    source = "def f[T: eval('1')](x: exec('2')) -> compile('3', '', 'eval'):\n    pass\n"
    report = audit_source(_module(tmp_path, source, name="ann.py"), [], frozenset())
    assert _rule_ids(report) == [DANGEROUS_CALL, DANGEROUS_CALL, DANGEROUS_CALL]

    safe_pos = "import yaml\nyaml.load('a: 1', yaml.SafeLoader)\n"
    rep_safe = audit_source(_module(tmp_path, safe_pos, name="pos.py"), ["yaml"], frozenset())
    assert rep_safe.findings == []
