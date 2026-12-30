# Security Policy & Threat Model

`riven-security-audit` is designed to audit untrusted source repositories safely.

## Built-In Safety Guarantees

1. **Read-Only Analysis**: Bundled Python scripts (`recon.py`, `scan.py`, `verify.py`, `attack_graph.py`, `report.py`, `audit.py`) open target repository files strictly in read-only mode and never modify target files.
2. **Never Executes Target Code**: No target repository files, build scripts, `setup.py`, `Makefile`, or `npm` lifecycle hooks are executed.
3. **Path-Traversal & Symlink Protection**: Every file read resolves canonically against the repository root (`safe_resolve_under_root`). Symlinks escaping the repository root are skipped and recorded as `skipped_unsafe_symlink`.
4. **Secret Redaction**: Hardcoded credentials and database connection URLs detected during scanning are masked with `[REDACTED_SECRET]` before being emitted into reports or SARIF output.
5. **Prompt-Injection Defense**: `recon.py` scans repository files for common prompt-injection phrases and surfaces them in `prompt_injection_signals`; `SKILL.md` and `references/prompt-injection-defense.md` enforce strict data-vs-instruction boundaries for coding agents.
6. **Zero Telemetry & Zero Hidden Network Calls**: The only outbound network request made by the scripts is `POST https://api.osv.dev/v1/querybatch` (package name, ecosystem, and version only — never source code) to check published dependency advisories. Pass `--no-network` to disable all outbound requests completely.
7. **Zero Third-Party Supply-Chain Dependencies**: All bundled scripts run on the Python 3.10+ standard library alone, eliminating third-party dependency risk from the auditor itself.

## Reporting a Vulnerability

If you discover a false-negative bypass, path-traversal bug, or secret-leakage issue in `riven-security-audit` itself, please open a private security advisory in the repository or report it with a minimal reproducible test case.
