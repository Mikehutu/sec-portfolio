# Research — s08-code-auditor

## Question

Which defects in AI-generated Python can be found mechanically, how large is the package
hallucination problem, and what should an AI-SBOM contain to be useful?

## Prior art

| Source | What it does | What we take | What we reject |
|---|---|---|---|
| Spracklen et al., package hallucinations [1][2] | Evaluates 16 code-generating LLMs over 576,000 samples and finds non-existent package recommendations | The hallucinated-dependency check as a first-class rule | Their model fleet and prompt datasets |
| Semgrep [3][4] | Pattern-based static analysis across languages | The rule-ID discipline and the idea of named, reviewable patterns | The full Semgrep engine and rule registry |
| CycloneDX [5][6] | SBOM specification with components, dependencies, and metadata | The component/dependency shape for our AI-SBOM output | The complete specification surface |
| pip-audit / OSV [7] | Maps installed packages to known advisories | The separation between "is this dependency declared" and "is it vulnerable" | Live OSV lookups in the default suite |

## Technique notes

The audit runs on the Python AST, not on text. `ast.parse` yields `Import` and `ImportFrom`
nodes; each module name is resolved to its top-level package. Classification:

- **stdlib** — present in `sys.stdlib_module_names`, no finding.
- **declared** — present in the project's declared dependencies (from `pyproject.toml` or a
  supplied list), no finding.
- **allowlisted** — present in a local allowlist of known-good packages, tagged `ALLOWLISTED`
  so a reviewer sees the trust decision.
- **hallucinated** — absent from all three, reported as `HALLUCINATED-DEP` with the import
  site and line number.

This is deliberately offline: we do not query PyPI, so we cannot distinguish "does not exist"
from "not declared here". The finding text says exactly that, which keeps the claim honest.
The hallucination literature is the reason the rule exists at all: models recommend packages
that do not exist, and an attacker can register the name [1][2].

Dangerous-call rules are AST-based and named: `eval`, `exec`, `compile`, `pickle.loads`,
`os.system`, `subprocess` with `shell=True`, `yaml.load` without `SafeLoader`, and
`tempfile.mktemp`. Each carries a rule ID and a severity, and a clean fixture must produce
zero findings.

The AI-SBOM is CycloneDX-shaped JSON [5][6]: `bomFormat`, `specVersion`, `metadata` with the
tool and timestamp, and `components` with name, version, and a `scope` of `required` or
`optional`. Each component carries a property recording whether it was declared or
allowlisted, so the SBOM documents the trust boundary rather than just the dependency list.

## Feasibility on our hardware

Pure stdlib (`ast`, `json`, `tomllib`). No network, no PyPI, no vulnerability database. The
fixtures are small Python files: one clean module and one that imports an undeclared package
and calls `eval`.

## Design decisions forced by the research

1. AST, not regex; import resolution and call detection are structural.
2. Three-way classification with an explicit allowlist, so "not declared" is not reported as
   "does not exist".
3. Findings carry rule IDs and line numbers; a reviewer can jump to the site.
4. SBOM output follows CycloneDX field names and records the trust decision per component.
5. Vulnerability lookup is out of scope; pip-audit/OSV is cited as the tool that does it, and
   the README says so.

## Claims we can make

- The auditor flags an undeclared import as `HALLUCINATED-DEP` and reports zero findings on
  the clean fixture.
- Dangerous-call rules are AST-based and unit-tested per rule.
- The SBOM is valid CycloneDX-shaped JSON with component scope and provenance properties.

## Claims we cannot make

- That a flagged package does not exist; the check is offline and only proves it is not
  declared or allowlisted.
- Vulnerability detection; there is no advisory lookup in this slice.
- Detection of logic flaws in general. The rules cover named dangerous constructs and
  dependency provenance, not semantic bugs.

## Sources

1. Spracklen et al., "We Have a Package for You! A Comprehensive Analysis of Package
   Hallucinations by Code Generating LLMs" — https://arxiv.org/abs/2406.10279
2. USENIX ;login article on package hallucinations —
   https://www.usenix.org/publications/loginonline/we-have-package-you-comprehensive-analysis-package-hallucinations-code
3. Semgrep repository — https://github.com/semgrep/semgrep/
4. Semgrep documentation, introduction — https://docs.semgrep.dev/introduction
5. CycloneDX specification overview — https://www.cyclonedx.org/specification/overview/
6. CycloneDX v1.7 JSON reference — https://www.cyclonedx.org/docs/1.7/json/
7. pip-audit, Python dependency vulnerability scanning —
   https://github.com/pypa/pip-audit/

Fetched: 2; search-result only: 5
