#!/usr/bin/env python3
"""Phase 2: Deterministic Security Analyzers (zero third-party dependencies).

Combines:
- Python exact AST + intra-procedural taint analysis (SQLi, CMDi, CodeI, Deser,
  SSTI, Path Traversal, SSRF, JWT bypass, Missing Auth/IDOR, Mass Assignment,
  Unsafe Logging, AI/LLM Prompt Injection, Zip-Slip, XXE, Weak Crypto/Random)
- JavaScript / TypeScript / React / Next.js structural analyzer (SQLi, CMDi,
  CodeI, Mass Assignment, XSS dangerouslySetInnerHTML/innerHTML, Path Traversal,
  SSRF, Open Redirect, Missing Auth, Unsafe Logging)
- Go structural security analyzer (SQLi, exec.Command shell injection,
  InsecureSkipVerify, Path Traversal, SSRF, template.HTML XSS)
- GitHub Actions CI/CD workflow scanner (pull_request_target RCE, script injection)
- Dockerfile security scanner (curl|sh, hardcoded secrets in ENV/ARG, root user)
- Config & hardcoded secret hygiene scanner (AWS, GitHub, Stripe, OpenAI, Slack,
  Google API, Private Keys, DB URLs with passwords — always redacted)
- Auditable inline suppressions (`# riven-ignore` / `// riven-ignore`)
- Optional Semgrep & Gitleaks adapters (if installed on PATH)
- Live OSV.dev batch dependency advisory scanner (with 24h local cache)
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import shutil
import subprocess
import time
import urllib.request
from pathlib import Path
from typing import Any

from recon import _attr_chain, run_recon

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

CVSS_DEFAULTS: dict[str, tuple[float, str]] = {
    "sql_injection": (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "command_injection": (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "code_injection": (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "ci_script_injection": (9.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N"),
    "template_injection": (9.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "unsafe_deserialization": (9.0, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "auth_bypass": (9.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "path_traversal": (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "zip_slip": (8.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H"),
    "xxe": (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "ssrf": (8.2, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N"),
    "idor": (8.1, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"),
    "missing_auth": (8.2, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"),
    "mass_assignment": (7.5, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N"),
    "hardcoded_secret": (8.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"),
    "xss": (6.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
    "open_redirect": (6.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
    "prompt_injection": (7.2, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N"),
    "vulnerable_dependency": (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "weak_crypto": (5.9, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "data_exposure": (5.9, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "insecure_cors": (6.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N"),
    "insecure_tls": (5.9, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "container_misconfig": (5.3, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N"),
    "debug_enabled": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
}

SQL_KW_RE = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE|DROP|UNION|ALTER|CREATE)\b", re.IGNORECASE)
SAFE_PATH_GUARDS = ("relative_to(", "secure_filename(", "path.basename(", "os.path.basename(", "filepath.Base(", "filepath.Clean(", "commonpath(", "startswith(", "strings.HasPrefix(")
SAFE_URL_GUARDS = ("ALLOWED_HOSTS", "allowlist", "whitelist", "urlparse(", "is_private", "ipaddress.")
SENSITIVE_LOG_RE = re.compile(r"\b(password|passwd|secret|api_key|apikey|access_token|refresh_token|authorization|private_key|credit_card|ssn)\b", re.IGNORECASE)
SENSITIVE_ROUTE_RE = re.compile(r"/(admin|users|accounts|orders|invoices|secrets|keys|config|delete|billing|tenant)", re.IGNORECASE)
AUTH_TOKENS = ("get_current_user", "require_auth", "login_required", "jwt_required", "authenticate", "isAuthenticated", "verifyToken", "requireAdmin", "requireRole", "current_user", "req.user", "session.get", "AuthMiddleware", "RequireAuth")
RIVEN_IGNORE_RE = re.compile(r"(?:#|//)\s*riven-ignore(?::\s*([A-Za-z0-9_\-,*]+))?", re.IGNORECASE)

SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str], str]] = [
    ("RIVEN-CFG-SEC-001", "Hardcoded AWS Access Key ID", re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), "critical"),
    ("RIVEN-CFG-SEC-002", "Hardcoded Private Key Material", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "critical"),
    ("RIVEN-CFG-SEC-004", "Hardcoded GitHub Personal Access Token", re.compile(r"\b(ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b"), "critical"),
    ("RIVEN-CFG-SEC-005", "Hardcoded Stripe Live Secret Key", re.compile(r"\b(sk_live_[A-Za-z0-9]{20,})\b"), "critical"),
    ("RIVEN-CFG-SEC-006", "Hardcoded Slack Token", re.compile(r"\b(xox[baprs]-[A-Za-z0-9\-]{15,})\b"), "high"),
    ("RIVEN-CFG-SEC-007", "Database Connection URL With Embedded Password", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s/'\"]+:([^@\s/'\"]{6,})@[^\s'\"]+"), "high"),
    (
        "RIVEN-CFG-SEC-003",
        "Hardcoded API Key or Secret Assignment",
        re.compile(r"""(?i)\b(JWT_SECRET|SECRET_KEY|API_KEY|DB_PASSWORD|DATABASE_PASSWORD|OPENAI_API_KEY|STRIPE_SECRET)\s*[:=]\s*['"](?!change_me|your_|example|placeholder|dummy|test|<|\$\{)([A-Za-z0-9_\-/+=.@!#$%^&*]{12,})['"]"""),
        "high",
    ),
]

GHA_UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{\s*github\.event\.(?:pull_request\.(?:title|body|head\.ref|head\.label)|issue\.(?:title|body)|comment\.body|review\.body|head_commit\.message)\s*\}\}"
)


def extract_lines(content: str, start_line: int, end_line: int, pad: int = 1) -> str:
    lines = content.splitlines()
    lo = max(1, start_line - pad)
    hi = min(len(lines), end_line + pad)
    return "\n".join(f"{i}: {lines[i - 1]}" for i in range(lo, hi + 1))


def _line_suppressed(lines: list[str], line_no: int, rule_id: str, category: str) -> bool:
    for check_ln in (line_no, line_no - 1):
        if 1 <= check_ln <= len(lines):
            m = RIVEN_IGNORE_RE.search(lines[check_ln - 1])
            if m:
                target = (m.group(1) or "*").strip().lower()
                if target in {"*", "all"}:
                    return True
                tokens = {t.strip() for t in target.split(",")}
                if rule_id.lower() in tokens or category.lower() in tokens:
                    return True
    return False


def _find_route(routes: list[dict[str, Any]], rel_path: str, line_no: int, fn_name: str | None) -> dict[str, Any] | None:
    file_routes = [r for r in routes if r["file_path"] == rel_path]
    if fn_name is not None:
        for r in file_routes:
            if r["handler"] == fn_name:
                return r
        return None
    preceding = [r for r in file_routes if r["line_number"] <= line_no and (line_no - r["line_number"]) <= 25]
    if preceding:
        return max(preceding, key=lambda r: r["line_number"])
    return None


def _is_dynamic_expr(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return False
    if isinstance(node, (ast.JoinedStr, ast.BinOp, ast.Call, ast.Name, ast.Subscript, ast.Attribute)):
        return True
    return any(_is_dynamic_expr(c) for c in ast.iter_child_nodes(node))


def _is_dynamic_string_construction(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True
    return False


def _expr_contains_sql(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str) and SQL_KW_RE.search(sub.value):
            return True
    return False


def _scan_python_file(rel_path: str, content: str, routes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    try:
        tree = ast.parse(content, filename=rel_path)
    except SyntaxError:
        return []

    findings: list[dict[str, Any]] = []
    lines = content.splitlines()

    def scan_fn(fn: ast.FunctionDef | ast.AsyncFunctionDef, fn_name: str) -> None:
        start_ln = fn.decorator_list[0].lineno if fn.decorator_list else fn.lineno
        end_ln = getattr(fn, "end_lineno", fn.lineno) or fn.lineno
        fn_src = "\n".join(lines[max(0, start_ln - 1) : min(len(lines), end_ln)])
        route = _find_route(routes, rel_path, fn.lineno, fn_name)
        entry_label = f"{route['method']} {route['path']} ({route['handler']})" if route else fn_name

        dynamic_sql_vars: set[str] = set()
        for node in ast.walk(fn):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                if _is_dynamic_string_construction(node.value) and _expr_contains_sql(node.value):
                    dynamic_sql_vars.add(node.targets[0].id)

        for node in ast.walk(fn):
            if not isinstance(node, ast.Call):
                continue
            callee = _attr_chain(node.func)
            if not callee:
                continue
            ln = node.lineno
            end_ln_c = getattr(node, "end_lineno", ln) or ln
            ev = extract_lines(content, ln, end_ln_c, pad=1)
            kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg}
            call_src = ast.get_source_segment(content, node) or (lines[ln - 1] if 1 <= ln <= len(lines) else "")

            # 1. SQL Injection (including SQLAlchemy text(f"..."))
            if any(callee == s or callee.endswith(f".{s}") for s in ("execute", "executemany", "executescript", "raw", "RawSQL", "text")):
                if node.args:
                    first = node.args[0]
                    is_sqli = (
                        (_is_dynamic_string_construction(first) and _expr_contains_sql(first))
                        or (isinstance(first, ast.Name) and first.id in dynamic_sql_vars)
                    )
                    if is_sqli:
                        findings.append({
                            "finding_type": "vulnerability",
                            "category": "sql_injection",
                            "cwe_id": "CWE-89",
                            "title": f"SQL Injection via dynamic query construction in {fn_name}",
                            "description": f"Database call `{callee}` executes a dynamically interpolated or concatenated SQL query instead of bound parameters.",
                            "file_path": rel_path,
                            "start_line": ln,
                            "end_line": end_ln_c,
                            "code_evidence": ev,
                            "entry_point": entry_label,
                            "attack_path_summary": f"{entry_label or 'Caller'} -> dynamic SQL string -> {callee}",
                            "missing_control": "Parameterized SQL query binding",
                            "exploitation_conditions": "Untrusted input reaches the interpolated SQL statement.",
                            "impact": "Arbitrary SQL execution, unauthorized data extraction, or database tampering.",
                            "severity": "critical" if route else "high",
                            "confidence": 0.94,
                            "remediation": "Use bound query parameters (`cursor.execute('SELECT ... WHERE id = ?', (val,))`) instead of string interpolation.",
                            "source_tool": "python_ast",
                            "source_rule_id": "RIVEN-AST-SQLI-001",
                            "metadata": {"function": fn_name, "callee": callee},
                        })

            # 2. OS Command Injection
            shell_true = "shell" in kw_map and isinstance(kw_map["shell"], ast.Constant) and kw_map["shell"].value is True
            if (callee in {"os.system", "os.popen"} or (callee.startswith("subprocess.") and shell_true)) and node.args and _is_dynamic_expr(node.args[0]) and "shlex.quote" not in fn_src:
                findings.append({
                    "finding_type": "vulnerability",
                    "category": "command_injection",
                    "cwe_id": "CWE-78",
                    "title": f"OS Command Injection via `{callee}` in {fn_name}",
                    "description": f"Shell command sink `{callee}` executes dynamic input via a shell interpreter.",
                    "file_path": rel_path,
                    "start_line": ln,
                    "end_line": end_ln_c,
                    "code_evidence": ev,
                    "entry_point": entry_label,
                    "attack_path_summary": f"{entry_label or 'Caller'} -> untrusted command string -> {callee}",
                    "missing_control": "Argument-list execution with `shell=False` and strict input allowlisting",
                    "exploitation_conditions": "Attacker controls characters interpolated into the shell command.",
                    "impact": "Arbitrary OS command execution under the application process privileges.",
                    "severity": "critical" if route else "high",
                    "confidence": 0.94,
                    "remediation": "Pass an explicit argument list to `subprocess.run(['cmd', arg], shell=False)` and validate arguments against a strict allowlist.",
                    "source_tool": "python_ast",
                    "source_rule_id": "RIVEN-AST-CMDI-001",
                    "metadata": {"function": fn_name, "callee": callee},
                })

            # 3. Code Injection
            if callee in {"eval", "exec"} and node.args and _is_dynamic_expr(node.args[0]):
                findings.append({
                    "finding_type": "vulnerability",
                    "category": "code_injection",
                    "cwe_id": "CWE-94",
                    "title": f"Dynamic code execution via `{callee}` in {fn_name}",
                    "description": f"`{callee}` evaluates a dynamically supplied string as executable Python code.",
                    "file_path": rel_path,
                    "start_line": ln,
                    "end_line": end_ln_c,
                    "code_evidence": ev,
                    "entry_point": entry_label,
                    "attack_path_summary": f"{entry_label or 'Caller'} -> dynamic expression -> {callee}",
                    "missing_control": "Safe data parsing (`json.loads`, `ast.literal_eval`) instead of dynamic code execution",
                    "exploitation_conditions": "Attacker-controlled or LLM-generated text reaches `eval`/`exec`.",
                    "impact": "Arbitrary Python code execution in the host process.",
                    "severity": "critical",
                    "confidence": 0.93,
                    "remediation": "Eliminate `eval`/`exec`. Parse structured input with `json.loads` or `ast.literal_eval`.",
                    "source_tool": "python_ast",
                    "source_rule_id": "RIVEN-AST-CODEI-001",
                    "metadata": {"function": fn_name, "callee": callee},
                })

            # 4. Unsafe Deserialization
            is_unsafe_yaml = callee == "yaml.load" and "SafeLoader" not in call_src and "CSafeLoader" not in call_src
            if callee in {"pickle.loads", "pickle.load", "yaml.unsafe_load", "marshal.loads"} or is_unsafe_yaml:
                findings.append({
                    "finding_type": "vulnerability",
                    "category": "unsafe_deserialization",
                    "cwe_id": "CWE-502",
                    "title": f"Unsafe deserialization via `{callee}` in {fn_name}",
                    "description": f"`{callee}` deserializes data without safe type restrictions, permitting arbitrary object construction.",
                    "file_path": rel_path,
                    "start_line": ln,
                    "end_line": end_ln_c,
                    "code_evidence": ev,
                    "entry_point": entry_label,
                    "attack_path_summary": f"{entry_label or 'Caller'} -> untrusted payload -> {callee}",
                    "missing_control": "`yaml.safe_load` or JSON schema deserialization",
                    "exploitation_conditions": "Untrusted serialized payload reaches the deserializer.",
                    "impact": "Arbitrary code execution during deserialization.",
                    "severity": "critical" if route else "high",
                    "confidence": 0.93,
                    "remediation": "Replace `yaml.load` with `yaml.safe_load`, and replace `pickle` with JSON + schema validation.",
                    "source_tool": "python_ast",
                    "source_rule_id": "RIVEN-AST-DESER-001",
                    "metadata": {"function": fn_name, "callee": callee},
                })

            # 5. Template Injection
            if callee in {"render_template_string", "jinja2.Template", "Template"} and node.args and _is_dynamic_expr(node.args[0]):
                findings.append({
                    "finding_type": "vulnerability",
                    "category": "template_injection",
                    "cwe_id": "CWE-1336",
                    "title": f"Server-Side Template Injection via `{callee}` in {fn_name}",
                    "description": f"`{callee}` compiles and renders a dynamically constructed template string.",
                    "file_path": rel_path,
                    "start_line": ln,
                    "end_line": end_ln_c,
                    "code_evidence": ev,
                    "entry_point": entry_label,
                    "attack_path_summary": f"{entry_label or 'Caller'} -> dynamic template string -> {callee}",
                    "missing_control": "Static template file with context variable binding",
                    "exploitation_conditions": "User input is concatenated into the template source string.",
                    "impact": "Server-side code execution and secret exposure.",
                    "severity": "critical" if route else "high",
                    "confidence": 0.89,
                    "remediation": "Render static template files and pass user-supplied values solely as template context parameters.",
                    "source_tool": "python_ast",
                    "source_rule_id": "RIVEN-AST-SSTI-001",
                    "metadata": {"function": fn_name, "callee": callee},
                })

            # 6. Path Traversal & Zip-Slip
            if callee in {"open", "send_file", "FileResponse"} and route and node.args and _is_dynamic_expr(node.args[0]):
                if not any(g in fn_src for g in SAFE_PATH_GUARDS):
                    findings.append({
                        "finding_type": "vulnerability",
                        "category": "path_traversal",
                        "cwe_id": "CWE-22",
                        "title": f"Path Traversal in `{callee}` via {route['method']} {route['path']}",
                        "description": f"Route `{route['handler']}` accesses filesystem path via `{callee}` without canonical root containment checks.",
                        "file_path": rel_path,
                        "start_line": ln,
                        "end_line": end_ln_c,
                        "code_evidence": ev,
                        "entry_point": entry_label,
                        "attack_path_summary": f"{entry_label} -> unvalidated filename/path -> {callee}",
                        "missing_control": "Canonical `Path.resolve()` + `relative_to(base_dir)` check",
                        "exploitation_conditions": "Attacker supplies `../` traversal sequences or absolute paths.",
                        "impact": "Arbitrary local file read or overwrite outside intended directory.",
                        "severity": "high",
                        "confidence": 0.88,
                        "remediation": "Resolve candidate path with `Path(base, name).resolve()` and assert `candidate.relative_to(base.resolve())`.",
                        "source_tool": "python_ast",
                        "source_rule_id": "RIVEN-AST-PATH-001",
                        "metadata": {"function": fn_name, "callee": callee, "route": route["path"]},
                    })

            if callee.endswith(".extractall") and "filter=" not in call_src and "relative_to(" not in fn_src:
                findings.append({
                    "finding_type": "vulnerability",
                    "category": "zip_slip",
                    "cwe_id": "CWE-22",
                    "title": f"Archive extraction Zip-Slip via `{callee}` in {fn_name}",
                    "description": "Unvalidated `extractall()` can write files outside the target directory via `../` archive entries.",
                    "file_path": rel_path,
                    "start_line": ln,
                    "end_line": end_ln_c,
                    "code_evidence": ev,
                    "entry_point": entry_label,
                    "attack_path_summary": f"{entry_label or fn_name} -> crafted archive member path -> {callee}",
                    "missing_control": "Tarfile `filter='data'` or explicit per-member canonical path validation",
                    "exploitation_conditions": "Untrusted zip or tar archive is extracted.",
                    "impact": "Arbitrary file overwrite leading to code execution.",
                    "severity": "high",
                    "confidence": 0.87,
                    "remediation": "Use `tarfile.extractall(..., filter='data')` (Python 3.12+) or validate every member's resolved target path stays inside the destination root.",
                    "source_tool": "python_ast",
                    "source_rule_id": "RIVEN-AST-ZIPSLIP-001",
                    "metadata": {"function": fn_name, "callee": callee},
                })

            # 7. SSRF
            if callee in {"requests.get", "requests.post", "requests.request", "httpx.get", "httpx.post", "urllib.request.urlopen"}:
                if route and node.args and _is_dynamic_expr(node.args[0]) and not any(g in fn_src for g in SAFE_URL_GUARDS):
                    findings.append({
                        "finding_type": "vulnerability",
                        "category": "ssrf",
                        "cwe_id": "CWE-918",
                        "title": f"Server-Side Request Forgery (SSRF) in {route['method']} {route['path']}",
                        "description": f"Route `{route['handler']}` sends outbound HTTP request via `{callee}` to a dynamic URL without host allowlisting or private-IP blocking.",
                        "file_path": rel_path,
                        "start_line": ln,
                        "end_line": end_ln_c,
                        "code_evidence": ev,
                        "entry_point": entry_label,
                        "attack_path_summary": f"{entry_label} -> unvalidated URL -> {callee}",
                        "missing_control": "URL host allowlist and RFC1918/link-local metadata IP blocking",
                        "exploitation_conditions": "Attacker controls the target URL parameter.",
                        "impact": "Internal network scanning, cloud metadata credential theft, or internal API access.",
                        "severity": "high",
                        "confidence": 0.85,
                        "remediation": "Enforce an explicit domain allowlist, require HTTPS, and block loopback/private/link-local resolved IPs.",
                        "source_tool": "python_ast",
                        "source_rule_id": "RIVEN-AST-SSRF-001",
                        "metadata": {"function": fn_name, "callee": callee, "route": route["path"]},
                    })

            # 8. JWT Verification Disabled
            if callee == "jwt.decode" and (("verify_signature" in call_src and "False" in call_src) or "verify=False" in call_src or '"none"' in call_src or "'none'" in call_src):
                findings.append({
                    "finding_type": "vulnerability",
                    "category": "auth_bypass",
                    "cwe_id": "CWE-347",
                    "title": "JWT signature verification disabled in `jwt.decode`",
                    "description": "JWT token verification disables cryptographic signature checks or allows the `none` algorithm.",
                    "file_path": rel_path,
                    "start_line": ln,
                    "end_line": end_ln_c,
                    "code_evidence": ev,
                    "entry_point": entry_label,
                    "attack_path_summary": f"{entry_label or fn_name} -> forged JWT accepted -> jwt.decode",
                    "missing_control": "Cryptographic JWT signature verification with pinned algorithms",
                    "exploitation_conditions": "Attacker forges arbitrary JWT claims without the signing secret.",
                    "impact": "Full authentication bypass and privilege escalation.",
                    "severity": "critical",
                    "confidence": 0.96,
                    "remediation": "Enable signature verification (`verify_signature: True`) and pin allowed algorithms (`algorithms=['HS256']` or `['RS256']`).",
                    "source_tool": "python_ast",
                    "source_rule_id": "RIVEN-AST-JWT-001",
                    "metadata": {"function": fn_name, "callee": callee},
                })

            # 9. Unsafe Logging of Sensitive Data
            if any(callee == s or callee.endswith(f".{s}") for s in ("logger.info", "logger.debug", "logger.warning", "logger.error", "logging.info", "logging.debug", "print")):
                if SENSITIVE_LOG_RE.search(call_src) and "redact" not in call_src.lower() and "mask" not in call_src.lower():
                    findings.append({
                        "finding_type": "vulnerability",
                        "category": "data_exposure",
                        "cwe_id": "CWE-532",
                        "title": f"Sensitive credential/data logged via `{callee}`",
                        "description": "Log statement references password, secret, token, API key, or PII variables without redaction.",
                        "file_path": rel_path,
                        "start_line": ln,
                        "end_line": end_ln_c,
                        "code_evidence": ev,
                        "entry_point": entry_label,
                        "attack_path_summary": f"{entry_label or fn_name} -> unredacted secret -> {callee}",
                        "missing_control": "Log redaction / removal of secret fields",
                        "exploitation_conditions": "Read access to application logs or log aggregation pipelines.",
                        "impact": "Credential or token leakage in persistent logs.",
                        "severity": "medium",
                        "confidence": 0.82,
                        "remediation": "Remove credential/secret values from log statements or apply structured log redaction.",
                        "source_tool": "python_ast",
                        "source_rule_id": "RIVEN-AST-LOG-001",
                        "metadata": {"function": fn_name, "callee": callee},
                    })

            # 10. Mass Assignment
            if callee == "setattr" and any(tok in fn_src for tok in ("payload.items()", "data.items()", "request.json")):
                findings.append({
                    "finding_type": "vulnerability",
                    "category": "mass_assignment",
                    "cwe_id": "CWE-915",
                    "title": f"Mass Assignment via dynamic `setattr` in {fn_name}",
                    "description": "Unvalidated request payload keys are dynamically assigned onto a domain object without an explicit field allowlist.",
                    "file_path": rel_path,
                    "start_line": ln,
                    "end_line": end_ln_c,
                    "code_evidence": ev,
                    "entry_point": entry_label,
                    "attack_path_summary": f"{entry_label or fn_name} -> arbitrary JSON keys -> setattr",
                    "missing_control": "Explicit Pydantic/DTO allowlist of mutable fields",
                    "exploitation_conditions": "Attacker injects privileged attributes (e.g., `role`, `is_admin`) in request payload.",
                    "impact": "Privilege escalation or unauthorized object state mutation.",
                    "severity": "high",
                    "confidence": 0.86,
                    "remediation": "Bind inputs through a strict schema and copy only explicitly permitted attributes.",
                    "source_tool": "python_ast",
                    "source_rule_id": "RIVEN-AST-MASS-001",
                    "metadata": {"function": fn_name, "callee": callee},
                })

            # 11. Weak Password Hashing (MD5/SHA1 on password)
            if callee in {"hashlib.md5", "hashlib.sha1"} and any(tok in call_src.lower() for tok in ("password", "passwd", "pwd")):
                findings.append({
                    "finding_type": "vulnerability",
                    "category": "weak_crypto",
                    "cwe_id": "CWE-916",
                    "title": f"Weak password hashing via `{callee}` in {fn_name}",
                    "description": f"`{callee}` is a fast, unsalted hash unsuitable for password storage.",
                    "file_path": rel_path,
                    "start_line": ln,
                    "end_line": end_ln_c,
                    "code_evidence": ev,
                    "entry_point": entry_label,
                    "attack_path_summary": f"Credential DB disclosure -> fast offline GPU cracking of {callee} hashes",
                    "missing_control": "Memory-hard password KDF (Argon2id, bcrypt, scrypt, or PBKDF2-HMAC-SHA256)",
                    "exploitation_conditions": "Attacker obtains stored password hashes.",
                    "impact": "Rapid offline password recovery.",
                    "severity": "high",
                    "confidence": 0.90,
                    "remediation": "Hash passwords with Argon2id, bcrypt, or `hashlib.pbkdf2_hmac('sha256', ..., salt, 310000)`.",
                    "source_tool": "python_ast",
                    "source_rule_id": "RIVEN-AST-CRYPTO-001",
                    "metadata": {"function": fn_name, "callee": callee},
                })

            # 12. AI / LLM Prompt Injection
            if any(callee.endswith(s) for s in ("completions.create", "responses.create", "messages.create", "generate_content")):
                if any(tok in fn_src for tok in ('f"', "f'", "+ user_", "+ prompt")) and "UNTRUSTED" not in fn_src:
                    findings.append({
                        "finding_type": "vulnerability",
                        "category": "prompt_injection",
                        "cwe_id": "CWE-77",
                        "title": f"Direct Prompt Injection risk in LLM call `{callee}`",
                        "description": "User-controlled input is interpolated directly into LLM prompt messages without untrusted-data framing or privilege boundaries.",
                        "file_path": rel_path,
                        "start_line": ln,
                        "end_line": end_ln_c,
                        "code_evidence": ev,
                        "entry_point": entry_label,
                        "attack_path_summary": f"{entry_label or fn_name} -> unsanitized user prompt -> {callee}",
                        "missing_control": "Strict system/user separation, untrusted-input delimiters, and output schema validation",
                        "exploitation_conditions": "Attacker crafts prompt override text in user input or retrieved context.",
                        "impact": "Instruction override, system prompt leakage, or unsafe downstream tool/code execution.",
                        "severity": "high" if any(t in fn_src for t in ("eval(", "exec(", "tools=", "subprocess")) else "medium",
                        "confidence": 0.83,
                        "remediation": "Keep untrusted user data out of system prompts, wrap untrusted data in randomized delimiters, and validate any model output before downstream use.",
                        "source_tool": "python_ast",
                        "source_rule_id": "RIVEN-AST-LLM-001",
                        "metadata": {"function": fn_name, "callee": callee},
                    })

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            scan_fn(node, node.name)
        elif isinstance(node, ast.ClassDef):
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    scan_fn(item, f"{node.name}.{item.name}")

    # Missing Auth / IDOR on Sensitive Python Routes
    for route in routes:
        if route["file_path"] != rel_path or route["has_auth_hint"]:
            continue
        if any(pub in route["path"].lower() for pub in ("/health", "/login", "/register", "/signup", "/public", "/docs", "/openapi")):
            continue
        fn_src = "\n".join(lines[max(0, route["line_number"] - 1) : min(len(lines), route["end_line"])])
        if any(tok in fn_src for tok in AUTH_TOKENS):
            continue
        is_sensitive = bool(SENSITIVE_ROUTE_RE.search(route["path"])) or route["method"] in {"DELETE", "PUT", "PATCH"}
        has_id = bool(re.search(r"\{[^}]*id[^}]*\}", route["path"], re.IGNORECASE))
        if is_sensitive or has_id:
            cat = "idor" if has_id else "missing_auth"
            findings.append({
                "finding_type": "vulnerability",
                "category": cat,
                "cwe_id": "CWE-639" if has_id else "CWE-306",
                "title": f"Missing authentication/authorization on {route['method']} {route['path']}",
                "description": f"Endpoint `{route['method']} {route['path']}` (`{route['handler']}`) accesses or mutates sensitive resources without a detected authentication dependency or ownership check.",
                "file_path": rel_path,
                "start_line": route["line_number"],
                "end_line": min(route["end_line"], route["line_number"] + 8),
                "code_evidence": extract_lines(content, route["line_number"], min(route["end_line"], route["line_number"] + 6), pad=0),
                "entry_point": f"{route['method']} {route['path']} ({route['handler']})",
                "attack_path_summary": f"External client -> {route['method']} {route['path']} (no auth/ownership check) -> unauthorized resource access",
                "missing_control": "Authentication dependency/middleware and object-level ownership enforcement",
                "exploitation_conditions": "Unauthenticated or unauthorized caller invokes the endpoint directly.",
                "impact": "Unauthorized read, modification, or deletion of protected resources.",
                "severity": "high",
                "confidence": 0.84,
                "remediation": "Require authentication (e.g., `Depends(get_current_user)`) and verify object ownership or role permissions before processing.",
                "source_tool": "python_ast",
                "source_rule_id": "RIVEN-AST-AUTH-001",
                "metadata": {"route": route["path"], "handler": route["handler"]},
            })

    return findings


def _scan_js_ts_file(rel_path: str, content: str, routes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    lines = content.splitlines()

    for idx, line in enumerate(lines, start=1):
        s = line.strip()
        if not s or s.startswith("//") or s.startswith("/*"):
            continue
        route = _find_route(routes, rel_path, idx, None)
        entry_label = f"{route['method']} {route['path']}" if route else rel_path
        ev = extract_lines(content, idx, idx, pad=1)

        # SQLi
        if re.search(r"\.(?:query|execute|raw)\s*\(", s) and SQL_KW_RE.search(s) and ("${" in s or "+" in s):
            findings.append({
                "finding_type": "vulnerability", "category": "sql_injection", "cwe_id": "CWE-89",
                "title": f"SQL Injection via template/concatenated query in {rel_path}",
                "description": "Database query call interpolates dynamic expressions directly into SQL text.",
                "file_path": rel_path, "start_line": idx, "end_line": idx, "code_evidence": ev,
                "entry_point": entry_label, "attack_path_summary": f"{entry_label} -> template literal SQL -> db.query",
                "missing_control": "Parameterized query placeholders (`$1`, `?`)",
                "exploitation_conditions": "Request parameter reaches interpolated SQL expression.",
                "impact": "Arbitrary SQL execution and database compromise.",
                "severity": "critical" if route else "high", "confidence": 0.92,
                "remediation": "Use parameterized SQL queries (e.g., `db.query('SELECT * FROM orders WHERE id = $1', [orderId])`).",
                "source_tool": "js_ts_analyzer", "source_rule_id": "RIVEN-JS-SQLI-001", "metadata": {},
            })

        # Command Injection
        if re.search(r"\b(?:execSync|child_process\.exec)\s*\(", s) and ("${" in s or "+" in s or re.search(r"\(\s*[a-zA-Z_]", s)):
            findings.append({
                "finding_type": "vulnerability", "category": "command_injection", "cwe_id": "CWE-78",
                "title": f"OS Command Injection via shell execution in {rel_path}",
                "description": "Node.js shell execution API receives dynamic input.",
                "file_path": rel_path, "start_line": idx, "end_line": idx, "code_evidence": ev,
                "entry_point": entry_label, "attack_path_summary": f"{entry_label} -> untrusted shell string -> execSync/exec",
                "missing_control": "`execFileSync` with static binary and argument array",
                "exploitation_conditions": "Attacker supplies shell metacharacters in request input.",
                "impact": "Arbitrary OS command execution.",
                "severity": "critical" if route else "high", "confidence": 0.92,
                "remediation": "Use `execFileSync('cmd', [arg])` without invoking a shell and validate input strictly.",
                "source_tool": "js_ts_analyzer", "source_rule_id": "RIVEN-JS-CMDI-001", "metadata": {},
            })

        # Mass Assignment
        if ("Object.assign(" in s and "req.body" in s) or re.search(r"\.create\s*\(\s*req\.body\s*\)", s):
            findings.append({
                "finding_type": "vulnerability", "category": "mass_assignment", "cwe_id": "CWE-915",
                "title": f"Mass Assignment from raw `req.body` in {rel_path}",
                "description": "Raw `req.body` is merged or persisted directly without field allowlisting.",
                "file_path": rel_path, "start_line": idx, "end_line": idx, "code_evidence": ev,
                "entry_point": entry_label, "attack_path_summary": f"{entry_label} -> raw req.body -> Object.assign/create",
                "missing_control": "Explicit schema validation (Zod/Joi) and field allowlist",
                "exploitation_conditions": "Attacker supplies privileged properties such as `role` or `isAdmin`.",
                "impact": "Privilege escalation or unauthorized record tampering.",
                "severity": "high", "confidence": 0.87,
                "remediation": "Validate request body with a strict schema and copy only explicitly allowed fields.",
                "source_tool": "js_ts_analyzer", "source_rule_id": "RIVEN-JS-MASS-001", "metadata": {},
            })

        # Code Injection
        if re.search(r"\b(?:eval|Function)\s*\(", s) and not re.search(r"\beval\s*\(\s*['\"]", s):
            findings.append({
                "finding_type": "vulnerability", "category": "code_injection", "cwe_id": "CWE-94",
                "title": f"Dynamic code execution in {rel_path}",
                "description": "Dynamic JavaScript evaluation (`eval` / `Function`) executes runtime strings.",
                "file_path": rel_path, "start_line": idx, "end_line": idx, "code_evidence": ev,
                "entry_point": entry_label, "attack_path_summary": f"{entry_label} -> dynamic expression -> eval/Function",
                "missing_control": "Safe JSON parsing instead of dynamic evaluation",
                "exploitation_conditions": "Untrusted string reaches evaluator.",
                "impact": "Remote code execution in Node.js or XSS in browser context.",
                "severity": "critical", "confidence": 0.88,
                "remediation": "Remove `eval` / `new Function` and use `JSON.parse`.",
                "source_tool": "js_ts_analyzer", "source_rule_id": "RIVEN-JS-CODEI-001", "metadata": {},
            })

        # XSS (React dangerouslySetInnerHTML / innerHTML without DOMPurify)
        if ("dangerouslySetInnerHTML" in s or ".innerHTML =" in s or ".innerHTML=" in s) and "DOMPurify" not in content and "sanitize" not in s.lower():
            findings.append({
                "finding_type": "vulnerability", "category": "xss", "cwe_id": "CWE-79",
                "title": f"Unsanitized HTML injection (XSS) in {rel_path}",
                "description": "Raw HTML is injected via `dangerouslySetInnerHTML` or `.innerHTML` without HTML sanitization (e.g., DOMPurify).",
                "file_path": rel_path, "start_line": idx, "end_line": idx, "code_evidence": ev,
                "entry_point": entry_label, "attack_path_summary": f"Untrusted HTML string -> {rel_path}:{idx} -> DOM execution",
                "missing_control": "React JSX auto-escaping or DOMPurify sanitization",
                "exploitation_conditions": "User-controlled or external HTML reaches the sink.",
                "impact": "Arbitrary JavaScript execution in victim browsers, session hijacking, and data theft.",
                "severity": "high", "confidence": 0.85,
                "remediation": "Render plain text via JSX or sanitize HTML strictly with `DOMPurify.sanitize(...)` before injection.",
                "source_tool": "js_ts_analyzer", "source_rule_id": "RIVEN-JS-XSS-001", "metadata": {},
            })

        # Open Redirect
        if re.search(r"\bres\.redirect\s*\(\s*req\.(?:query|body|params)", s):
            findings.append({
                "finding_type": "vulnerability", "category": "open_redirect", "cwe_id": "CWE-601",
                "title": f"Unvalidated Open Redirect in {rel_path}",
                "description": "`res.redirect` receives an unvalidated request parameter directly.",
                "file_path": rel_path, "start_line": idx, "end_line": idx, "code_evidence": ev,
                "entry_point": entry_label, "attack_path_summary": f"{entry_label} -> attacker URL -> res.redirect",
                "missing_control": "Strict relative-path or trusted-host redirect allowlist",
                "exploitation_conditions": "Victim clicks crafted link containing attacker redirect target.",
                "impact": "Phishing and OAuth token interception via trusted domain redirect.",
                "severity": "medium", "confidence": 0.86,
                "remediation": "Validate redirect targets against an explicit allowlist or enforce safe local relative paths starting with `/` (not `//`).",
                "source_tool": "js_ts_analyzer", "source_rule_id": "RIVEN-JS-REDIR-001", "metadata": {},
            })

    # Missing Auth on sensitive Express / Next.js routes
    for route in routes:
        if route["file_path"] != rel_path or route["has_auth_hint"]:
            continue
        if any(pub in route["path"].lower() for pub in ("/health", "/login", "/register", "/public")):
            continue
        window = "\n".join(lines[max(0, route["line_number"] - 1) : min(len(lines), route["end_line"])])
        if any(tok in window for tok in AUTH_TOKENS):
            continue
        if SENSITIVE_ROUTE_RE.search(route["path"]) or route["method"] in {"DELETE", "PUT", "PATCH"}:
            findings.append({
                "finding_type": "vulnerability", "category": "missing_auth", "cwe_id": "CWE-306",
                "title": f"Missing authentication/authorization on {route['method']} {route['path']}",
                "description": f"Endpoint `{route['method']} {route['path']}` handles sensitive operations without detected auth middleware.",
                "file_path": rel_path, "start_line": route["line_number"],
                "end_line": min(route["end_line"], route["line_number"] + 6),
                "code_evidence": extract_lines(content, route["line_number"], min(route["end_line"], route["line_number"] + 5), pad=0),
                "entry_point": f"{route['method']} {route['path']}",
                "attack_path_summary": f"External client -> {route['method']} {route['path']} (no auth middleware) -> sensitive operation",
                "missing_control": "Authentication middleware and authorization check",
                "exploitation_conditions": "Unauthenticated HTTP client calls endpoint directly.",
                "impact": "Unauthorized access or state mutation.",
                "severity": "high", "confidence": 0.82,
                "remediation": "Attach authentication middleware and verify caller authorization before handling the request.",
                "source_tool": "js_ts_analyzer", "source_rule_id": "RIVEN-JS-AUTH-001", "metadata": {"route": route["path"]},
            })

    return findings


def _scan_go_file(rel_path: str, content: str, routes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    lines = content.splitlines()
    for idx, line in enumerate(lines, start=1):
        s = line.strip()
        if not s or s.startswith("//"):
            continue
        route = _find_route(routes, rel_path, idx, None)
        entry_label = f"{route['method']} {route['path']}" if route else rel_path
        ev = extract_lines(content, idx, idx, pad=1)

        # Go SQLi: db.Query / db.Exec / QueryRow with + or fmt.Sprintf
        if re.search(r"\.(?:Query|QueryRow|Exec)\s*\(", s) and ("fmt.Sprintf(" in s or ("+" in s and SQL_KW_RE.search(s))):
            findings.append({
                "finding_type": "vulnerability", "category": "sql_injection", "cwe_id": "CWE-89",
                "title": f"Go SQL Injection via formatted/concatenated query in {rel_path}",
                "description": "`database/sql` call constructs SQL dynamically via `fmt.Sprintf` or string concatenation.",
                "file_path": rel_path, "start_line": idx, "end_line": idx, "code_evidence": ev,
                "entry_point": entry_label, "attack_path_summary": f"{entry_label} -> fmt.Sprintf SQL -> database/sql",
                "missing_control": "Bound SQL placeholders (`$1` or `?`)",
                "exploitation_conditions": "Untrusted input reaches formatted SQL string.",
                "impact": "Arbitrary SQL execution and database compromise.",
                "severity": "critical", "confidence": 0.92,
                "remediation": "Pass query arguments separately: `db.Query(\"SELECT ... WHERE id = $1\", id)`.",
                "source_tool": "go_analyzer", "source_rule_id": "RIVEN-GO-SQLI-001", "metadata": {},
            })

        # Go Command Injection: exec.Command("sh"|"bash", "-c", ...)
        if re.search(r'exec\.Command(?:Context)?\s*\([^)]*"(?:sh|bash|cmd)"\s*,\s*"(?:-c|/C)"', s):
            findings.append({
                "finding_type": "vulnerability", "category": "command_injection", "cwe_id": "CWE-78",
                "title": f"Go OS Command Injection via shell invocation in {rel_path}",
                "description": "`exec.Command` invokes an OS shell (`sh -c` / `bash -c`) with dynamic input.",
                "file_path": rel_path, "start_line": idx, "end_line": idx, "code_evidence": ev,
                "entry_point": entry_label, "attack_path_summary": f"{entry_label} -> shell string -> exec.Command",
                "missing_control": "Direct binary invocation without shell interpreter",
                "exploitation_conditions": "Untrusted input reaches shell command argument.",
                "impact": "Arbitrary OS command execution.",
                "severity": "critical", "confidence": 0.93,
                "remediation": "Invoke the target executable directly with separate arguments: `exec.Command(\"ping\", \"-c\", \"1\", host)`.",
                "source_tool": "go_analyzer", "source_rule_id": "RIVEN-GO-CMDI-001", "metadata": {},
            })

        # Go TLS InsecureSkipVerify
        if re.search(r"\bInsecureSkipVerify\s*:\s*true\b", s):
            findings.append({
                "finding_type": "vulnerability", "category": "insecure_tls", "cwe_id": "CWE-295",
                "title": f"TLS certificate verification disabled (`InsecureSkipVerify: true`) in {rel_path}",
                "description": "`tls.Config` disables server certificate verification.",
                "file_path": rel_path, "start_line": idx, "end_line": idx, "code_evidence": ev,
                "entry_point": entry_label, "attack_path_summary": f"Network MITM -> {rel_path}:{idx}",
                "missing_control": "TLS certificate verification enabled",
                "exploitation_conditions": "Attacker intercepts outbound TLS connection.",
                "impact": "MITM traffic interception and credential tampering.",
                "severity": "medium", "confidence": 0.94,
                "remediation": "Remove `InsecureSkipVerify: true` and configure a trusted `RootCAs` pool.",
                "source_tool": "go_analyzer", "source_rule_id": "RIVEN-GO-TLS-001", "metadata": {},
            })

        # Go template.HTML XSS
        if "template.HTML(" in s and not re.search(r'template\.HTML\(\s*"[^"]*"\s*\)', s):
            findings.append({
                "finding_type": "vulnerability", "category": "xss", "cwe_id": "CWE-79",
                "title": f"Bypassed HTML escaping via `template.HTML` in {rel_path}",
                "description": "Converting dynamic input to `template.HTML` bypasses Go's `html/template` auto-escaping.",
                "file_path": rel_path, "start_line": idx, "end_line": idx, "code_evidence": ev,
                "entry_point": entry_label, "attack_path_summary": f"{entry_label} -> template.HTML -> browser DOM",
                "missing_control": "Default `html/template` auto-escaping or bluemonday HTML sanitization",
                "exploitation_conditions": "Untrusted string passed to `template.HTML`.",
                "impact": "Cross-site scripting (XSS).",
                "severity": "high", "confidence": 0.85,
                "remediation": "Pass plain strings to `html/template` or sanitize HTML with `bluemonday` first.",
                "source_tool": "go_analyzer", "source_rule_id": "RIVEN-GO-XSS-001", "metadata": {},
            })

    return findings


def _scan_github_actions_and_docker(rel_path: str, content: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    lines = content.splitlines()

    if rel_path.startswith(".github/workflows/") and rel_path.endswith((".yml", ".yaml")):
        for idx, line in enumerate(lines, start=1):
            if GHA_UNTRUSTED_EXPR_RE.search(line):
                findings.append({
                    "finding_type": "vulnerability", "category": "ci_script_injection", "cwe_id": "CWE-78",
                    "title": f"GitHub Actions script injection via untrusted event expression in {rel_path}",
                    "description": "Untrusted PR/issue metadata (`${{ github.event.* }}`) is interpolated directly into a workflow shell step before shell parsing.",
                    "file_path": rel_path, "start_line": idx, "end_line": idx,
                    "code_evidence": extract_lines(content, idx, idx, pad=1),
                    "entry_point": rel_path,
                    "attack_path_summary": f"External PR/issue title or body -> {rel_path}:{idx} -> arbitrary CI runner shell execution",
                    "missing_control": "Pass expression via step `env:` variable and reference `$ENV_VAR` in shell",
                    "exploitation_conditions": "External contributor opens a PR or issue with shell metacharacters in title/body/branch name.",
                    "impact": "Arbitrary code execution in CI runner, GITHUB_TOKEN / secret exfiltration, and repository compromise.",
                    "severity": "critical", "confidence": 0.94,
                    "remediation": "Bind `${{ github.event.* }}` to an intermediate `env:` variable and quote `\"$VAR\"` inside the `run:` script.",
                    "source_tool": "ci_infra_scanner", "source_rule_id": "RIVEN-GHA-INJ-001", "metadata": {},
                })

        if "pull_request_target" in content and "github.event.pull_request.head" in content:
            ln = next((i for i, l in enumerate(lines, start=1) if "pull_request_target" in l), 1)
            findings.append({
                "finding_type": "vulnerability", "category": "ci_script_injection", "cwe_id": "CWE-829",
                "title": f"Dangerous `pull_request_target` checking out untrusted PR head in {rel_path}",
                "description": "Workflow uses privileged `pull_request_target` trigger while referencing `github.event.pull_request.head`, exposing repository secrets to untrusted fork code.",
                "file_path": rel_path, "start_line": ln, "end_line": ln,
                "code_evidence": extract_lines(content, ln, ln, pad=1),
                "entry_point": rel_path,
                "attack_path_summary": f"Fork PR -> pull_request_target -> checkout PR head -> privileged CI secret theft",
                "missing_control": "Use `pull_request` trigger or never checkout/execute PR head code under `pull_request_target`",
                "exploitation_conditions": "Any external fork opens a pull request.",
                "impact": "CI secret exfiltration and write-token repository compromise.",
                "severity": "critical", "confidence": 0.91,
                "remediation": "Switch to `pull_request`, or isolate untrusted PR builds from privileged secret-bearing workflows.",
                "source_tool": "ci_infra_scanner", "source_rule_id": "RIVEN-GHA-PRT-001", "metadata": {},
            })

    if Path(rel_path).name == "Dockerfile" or Path(rel_path).name.startswith("Dockerfile."):
        for idx, line in enumerate(lines, start=1):
            if re.search(r"\b(?:curl|wget)\b.*\|\s*(?:sh|bash)\b", line):
                findings.append({
                    "finding_type": "vulnerability", "category": "container_misconfig", "cwe_id": "CWE-829",
                    "title": f"Unverified remote script piped to shell in {rel_path}",
                    "description": "Dockerfile downloads and executes a remote script directly via pipe to `sh`/`bash` without checksum verification.",
                    "file_path": rel_path, "start_line": idx, "end_line": idx,
                    "code_evidence": extract_lines(content, idx, idx, pad=1),
                    "entry_point": rel_path,
                    "attack_path_summary": f"Compromised upstream script -> {rel_path}:{idx} -> malicious image build",
                    "missing_control": "Pinned artifact download with SHA-256 checksum verification",
                    "exploitation_conditions": "Upstream host compromise or MITM during build.",
                    "impact": "Supply-chain compromise of built container image.",
                    "severity": "high", "confidence": 0.87,
                    "remediation": "Download version-pinned artifacts, verify their SHA-256 digest, and then execute.",
                    "source_tool": "ci_infra_scanner", "source_rule_id": "RIVEN-DOCKER-PIPE-001", "metadata": {},
                })
        if "FROM " in content and not re.search(r"^\s*USER\s+(?!root\b|0\b)\S+", content, re.MULTILINE):
            ln = next((i for i, l in enumerate(lines, start=1) if l.strip().startswith("FROM ")), 1)
            findings.append({
                "finding_type": "defense_in_depth", "category": "container_misconfig", "cwe_id": "CWE-250",
                "title": f"Container runs as default root user (no non-root USER) in {rel_path}",
                "description": "Dockerfile does not drop privileges to a non-root `USER`.",
                "file_path": rel_path, "start_line": ln, "end_line": ln,
                "code_evidence": extract_lines(content, ln, ln, pad=1),
                "entry_point": rel_path,
                "attack_path_summary": f"Application RCE -> root inside container -> elevated container escape risk",
                "missing_control": "Non-root `USER` directive in final image stage",
                "exploitation_conditions": "Requires an initial code execution vulnerability inside the container.",
                "impact": "Increases blast radius of in-container compromises.",
                "severity": "low", "confidence": 0.84,
                "remediation": "Create a dedicated unprivileged user and add `USER <nonroot>` in the final stage.",
                "source_tool": "ci_infra_scanner", "source_rule_id": "RIVEN-DOCKER-USER-001", "metadata": {},
            })

    return findings


def _scan_config_and_secrets(rel_path: str, content: str, *, is_test: bool = False) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    lines = content.splitlines()
    is_example = is_test or any(tok in rel_path.lower() for tok in (".example", ".sample", "readme", ".md"))

    if not is_example:
        for rule_id, title, pat, sev in SECRET_PATTERNS:
            for m in pat.finditer(content):
                ln = content.count("\n", 0, m.start()) + 1
                raw_ln = lines[ln - 1] if ln <= len(lines) else ""
                redacted = re.sub(r"(['\"])[A-Za-z0-9_\-/+=.@!#$%^&*]{8,}(['\"])", r"\1[REDACTED_SECRET]\2", raw_ln)
                redacted = re.sub(r"://([^:\s/'\"]+):([^@\s/'\"]+)@", r"://\1:[REDACTED_SECRET]@", redacted)
                findings.append({
                    "finding_type": "vulnerability", "category": "hardcoded_secret", "cwe_id": "CWE-798",
                    "title": f"{title} in {rel_path}",
                    "description": "Hardcoded credential or signing secret committed in repository source/config.",
                    "file_path": rel_path, "start_line": ln, "end_line": ln,
                    "code_evidence": f"{ln}: {redacted}", "entry_point": rel_path,
                    "attack_path_summary": f"Repository read access -> {rel_path}:{ln} -> secret compromise",
                    "missing_control": "Environment variable or secret manager injection",
                    "exploitation_conditions": "Access to repository, build artifacts, or container image.",
                    "impact": "Credential compromise, token forgery, or unauthorized third-party access.",
                    "severity": sev, "confidence": 0.91,
                    "remediation": "Rotate the exposed credential, purge it from history, and inject it at runtime via environment variables.",
                    "source_tool": "config_scanner", "source_rule_id": rule_id, "metadata": {},
                })

    if re.search(r"allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]", content) and re.search(r"allow_credentials\s*=\s*True", content):
        for idx, line in enumerate(lines, start=1):
            if re.search(r"allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]", line):
                findings.append({
                    "finding_type": "vulnerability", "category": "insecure_cors", "cwe_id": "CWE-942",
                    "title": f"Wildcard CORS with credentials enabled in {rel_path}",
                    "description": "CORS configuration permits `*` origins alongside `allow_credentials=True`.",
                    "file_path": rel_path, "start_line": idx, "end_line": min(len(lines), idx + 2),
                    "code_evidence": extract_lines(content, idx, min(len(lines), idx + 2), pad=1),
                    "entry_point": rel_path, "attack_path_summary": f"Malicious origin -> credentialed cross-origin request -> {rel_path}:{idx}",
                    "missing_control": "Explicit trusted origin allowlist",
                    "exploitation_conditions": "Authenticated browser user visits attacker-controlled origin.",
                    "impact": "Cross-origin data exfiltration.",
                    "severity": "medium", "confidence": 0.88,
                    "remediation": "Replace `*` with an explicit list of trusted origins.",
                    "source_tool": "config_scanner", "source_rule_id": "RIVEN-CFG-CORS-001", "metadata": {},
                })
                break

    for idx, line in enumerate(lines, start=1):
        if re.search(r"\b(?:requests|httpx|session)\.\w+\([^)]*verify\s*=\s*False", line):
            findings.append({
                "finding_type": "vulnerability", "category": "insecure_tls", "cwe_id": "CWE-295",
                "title": f"TLS certificate verification disabled in {rel_path}",
                "description": "Outbound HTTPS call sets `verify=False`, permitting MITM interception.",
                "file_path": rel_path, "start_line": idx, "end_line": idx,
                "code_evidence": extract_lines(content, idx, idx, pad=1),
                "entry_point": rel_path, "attack_path_summary": f"Network MITM -> {rel_path}:{idx}",
                "missing_control": "TLS certificate validation enabled",
                "exploitation_conditions": "Attacker intercepts outbound network path.",
                "impact": "Traffic interception and tampering.",
                "severity": "medium", "confidence": 0.91,
                "remediation": "Remove `verify=False` and configure trusted CA bundles if needed.",
                "source_tool": "config_scanner", "source_rule_id": "RIVEN-CFG-TLS-001", "metadata": {},
            })
    return findings


def run_optional_semgrep(repo_root: Path, scope_paths: list[str]) -> tuple[str, str | None, list[dict[str, Any]]]:
    binary = shutil.which("semgrep")
    if not binary:
        return "skipped_unavailable", "semgrep CLI not installed on PATH", []
    targets = [str((repo_root / p).resolve()) for p in scope_paths] or [str(repo_root.resolve())]
    try:
        proc = subprocess.run(
            [binary, "--config", "auto", "--json", "--quiet", "--metrics=off", *targets],
            cwd=str(repo_root), capture_output=True, text=True, timeout=120, shell=False,
        )
    except Exception as exc:
        return "analysis_failed", f"Semgrep execution failed: {exc}", []
    if proc.returncode not in {0, 1}:
        return "analysis_failed", f"Semgrep exited with code {proc.returncode}", []
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError as exc:
        return "analysis_failed", f"Invalid Semgrep JSON: {exc}", []

    sev_map = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
    canonical = repo_root.resolve()
    out: list[dict[str, Any]] = []
    for item in data.get("results", []):
        raw_p = Path(item.get("path", ""))
        try:
            rel = raw_p.resolve().relative_to(canonical).as_posix() if raw_p.is_absolute() else raw_p.as_posix()
        except ValueError:
            continue
        sl = int(item.get("start", {}).get("line", 1))
        el = max(sl, int(item.get("end", {}).get("line", sl)))
        extra = item.get("extra", {})
        meta = extra.get("metadata", {}) or {}
        rule_id = str(item.get("check_id", "semgrep"))
        out.append({
            "finding_type": "vulnerability",
            "category": str(meta.get("category", "static_analysis")).lower().replace("-", "_"),
            "cwe_id": meta.get("cwe", [None])[0].split(":")[0] if isinstance(meta.get("cwe"), list) and meta.get("cwe") else None,
            "title": f"[Semgrep] {rule_id.split('.')[-1]} in {rel}",
            "description": str(extra.get("message", "Semgrep security finding")),
            "file_path": rel, "start_line": sl, "end_line": el,
            "code_evidence": str(extra.get("lines", "")).strip() or f"{sl}: <evidence>",
            "entry_point": rel, "attack_path_summary": f"Semgrep rule `{rule_id}` matched at {rel}:{sl}",
            "missing_control": "Rule-specific secure coding control",
            "exploitation_conditions": "Verify reachability and exploitability in application context.",
            "impact": str(meta.get("impact", "Potential security weakness.")),
            "severity": sev_map.get(str(extra.get("severity", "WARNING")).upper(), "medium"),
            "confidence": 0.80,
            "remediation": str(extra.get("fix", "Review flagged code and apply rule guidance.")),
            "source_tool": "semgrep", "source_rule_id": rule_id, "metadata": {},
        })
    return ("reviewed_confirmed_findings" if out else "reviewed_no_findings"), f"Semgrep completed with {len(out)} candidate(s).", out


def run_osv_scan(intel: dict[str, Any], *, allow_network: bool = True, cache_path: Path | None = None) -> tuple[str, str | None, list[dict[str, Any]]]:
    pinned = [d for d in intel.get("dependencies", []) if d.get("version")]
    if not pinned:
        return "reviewed_no_findings", "No version-pinned dependencies discovered.", []

    cache_file = cache_path or (Path.home() / ".cache" / "riven-security-audit" / "osv_cache.json")
    cache: dict[str, Any] = {}
    if cache_file.exists():
        try:
            cache = json.loads(cache_file.read_text(encoding="utf-8"))
        except Exception:
            cache = {}

    now = time.time()
    ttl = 86400
    to_query: list[dict[str, Any]] = []
    results_map: dict[str, list[dict[str, Any]]] = {}

    for dep in pinned:
        key = f"{dep['ecosystem']}:{dep['name']}@{dep['version']}"
        entry = cache.get(key)
        if entry and (now - float(entry.get("ts", 0))) < ttl:
            results_map[key] = entry.get("vulns", [])
        else:
            to_query.append(dep)

    if to_query:
        if not allow_network:
            return "skipped_unavailable", "OSV network lookups disabled and uncached dependencies exist.", []
        body = json.dumps({
            "queries": [{"package": {"name": d["name"], "ecosystem": d["ecosystem"]}, "version": d["version"]} for d in to_query]
        }).encode("utf-8")
        req = urllib.request.Request(
            "https://api.osv.dev/v1/querybatch",
            data=body,
            headers={"Content-Type": "application/json", "User-Agent": "riven-security-audit-skill/1.1"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                resp_data = json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            return "skipped_unavailable", f"OSV API unreachable ({type(exc).__name__}: {exc})", []

        for dep, res in zip(to_query, resp_data.get("results", [])):
            key = f"{dep['ecosystem']}:{dep['name']}@{dep['version']}"
            vulns = res.get("vulns", []) if isinstance(res, dict) else []
            results_map[key] = vulns
            cache[key] = {"ts": now, "vulns": vulns}
        try:
            cache_file.parent.mkdir(parents=True, exist_ok=True)
            cache_file.write_text(json.dumps(cache, indent=2), encoding="utf-8")
        except OSError:
            pass

    import_graph = intel.get("import_graph", {})
    findings: list[dict[str, Any]] = []
    for dep in pinned:
        key = f"{dep['ecosystem']}:{dep['name']}@{dep['version']}"
        vulns = results_map.get(key, [])
        if not vulns:
            continue
        norm = dep["name"].lower().replace("-", "_")
        importers = [
            fp for fp, imps in import_graph.items()
            if any(i.lower().replace("-", "_") == norm or i.lower().startswith(f"{dep['name'].lower()}/") for i in imps)
        ]
        for v in vulns[:5]:
            adv_id = str(v.get("id", "OSV-UNKNOWN"))
            aliases = v.get("aliases") or []
            cve = next((a for a in aliases if str(a).startswith("CVE-")), adv_id)
            db_sev = str((v.get("database_specific") or {}).get("severity", "medium")).lower()
            sev = "medium" if db_sev == "moderate" else (db_sev if db_sev in SEVERITY_RANK else "medium")
            reach = f"Imported in: {', '.join(importers[:5])}" if importers else "No direct top-level import detected (may be transitive)."
            findings.append({
                "finding_type": "vulnerability", "category": "vulnerable_dependency", "cwe_id": "CWE-1395",
                "title": f"Vulnerable dependency {dep['name']} {dep['version']} ({cve})",
                "description": f"{str(v.get('summary') or adv_id)[:300]} | Reachability: {reach}",
                "file_path": dep["manifest_path"], "start_line": dep["line_number"], "end_line": dep["line_number"],
                "code_evidence": f"{dep['line_number']}: {dep['raw_spec']}",
                "entry_point": importers[0] if importers else dep["manifest_path"],
                "attack_path_summary": f"{dep['manifest_path']}:{dep['line_number']} -> {dep['name']}@{dep['version']} ({cve})",
                "missing_control": "Patched dependency version",
                "exploitation_conditions": "Application invokes affected package code paths.",
                "impact": f"Published security advisory {adv_id}.",
                "severity": sev, "confidence": 0.93 if importers else 0.78,
                "remediation": f"Upgrade `{dep['name']}` to a non-vulnerable version per {adv_id}.",
                "source_tool": "osv", "source_rule_id": adv_id,
                "metadata": {"package": dep["name"], "version": dep["version"], "ecosystem": dep["ecosystem"], "imported_by": importers},
            })
    return ("reviewed_confirmed_findings" if findings else "reviewed_no_findings"), f"Checked {len(pinned)} pinned dependencies; {len(findings)} advisory match(es).", findings


def compute_stable_id(finding: dict[str, Any]) -> tuple[str, str]:
    cleaned = []
    for ln in str(finding.get("code_evidence", "")).splitlines():
        parts = ln.split(":", 1)
        cleaned.append(parts[1].strip() if len(parts) == 2 and parts[0].strip().isdigit() else ln.strip())
    core = "|".join(l for l in cleaned if l)[:240]
    cat = str(finding.get("category", "")).lower().strip()
    canonical = "::".join([
        cat,
        str(finding.get("file_path", "")).replace("\\", "/").lstrip("/").lower(),
        str(finding.get("entry_point") or "").strip().lower(),
        str(finding.get("source_rule_id") or "").strip().lower() if cat == "vulnerable_dependency" else "",
        core,
    ])
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return digest, f"RVN-{digest[:10].upper()}"


def normalize_and_deduplicate(raw_findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_fp: dict[str, dict[str, Any]] = {}
    by_loc: dict[tuple[str, str, int], dict[str, Any]] = {}

    for raw in raw_findings:
        item = dict(raw)
        item["file_path"] = str(item["file_path"]).replace("\\", "/").lstrip("/")
        item["category"] = str(item["category"]).lower().strip().replace(" ", "_")
        sev = str(item.get("severity", "medium")).lower()
        item["severity"] = sev if sev in SEVERITY_RANK else "medium"
        fp, stable_id = compute_stable_id(item)
        item["fingerprint"] = fp
        item["stable_id"] = stable_id
        score, vec = CVSS_DEFAULTS.get(item["category"], (5.5, None))
        item["cvss_score"] = score
        item["cvss_vector"] = vec

        loc_key = (item["category"], item["file_path"], int(item["start_line"]) // 3)
        existing = by_fp.get(fp) or (by_loc.get(loc_key) if item["category"] != "vulnerable_dependency" else None)
        if existing is None:
            by_fp[fp] = item
            if item["category"] != "vulnerable_dependency":
                by_loc[loc_key] = item
        else:
            if float(item.get("confidence", 0)) > float(existing.get("confidence", 0)):
                existing["confidence"] = min(0.99, round(float(item["confidence"]) + 0.03, 3))
            if SEVERITY_RANK[item["severity"]] > SEVERITY_RANK[existing["severity"]]:
                existing["severity"] = item["severity"]

    out = list(by_fp.values())
    out.sort(key=lambda f: (-SEVERITY_RANK.get(f["severity"], 0), -float(f.get("confidence", 0)), f["file_path"], int(f["start_line"])))
    return out


def run_deterministic_scan(
    repo_root: Path,
    intel: dict[str, Any],
    *,
    allow_network_osv: bool = True,
    enable_semgrep: bool = True,
    include_tests: bool = False,
) -> dict[str, Any]:
    raw_findings: list[dict[str, Any]] = []
    suppressed: list[dict[str, Any]] = []
    analyzer_statuses: dict[str, dict[str, Any]] = {}
    limitations: list[dict[str, str]] = []
    routes = intel.get("routes", [])

    ast_count = 0
    cfg_count = 0
    for f in intel["indexed_files"]:
        rel = f["rel_path"]
        is_test = bool(f.get("is_test", False))
        if is_test and not include_tests:
            continue
        fp = repo_root.resolve() / rel
        try:
            content = fp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        file_lines = content.splitlines()
        file_cands: list[dict[str, Any]] = []

        if f["language"] == "python":
            res = _scan_python_file(rel, content, routes)
            ast_count += len(res)
            file_cands.extend(res)
        elif f["language"] in {"javascript", "typescript", "tsx"}:
            res = _scan_js_ts_file(rel, content, routes)
            ast_count += len(res)
            file_cands.extend(res)
        elif f["language"] == "go":
            res = _scan_go_file(rel, content, routes)
            ast_count += len(res)
            file_cands.extend(res)

        ci_res = _scan_github_actions_and_docker(rel, content)
        cfg_count += len(ci_res)
        file_cands.extend(ci_res)

        cfg_res = _scan_config_and_secrets(rel, content, is_test=is_test)
        cfg_count += len(cfg_res)
        file_cands.extend(cfg_res)

        for cand in file_cands:
            if _line_suppressed(file_lines, int(cand["start_line"]), str(cand.get("source_rule_id", "")), str(cand["category"])):
                suppressed.append({"file_path": rel, "line": cand["start_line"], "rule_id": cand.get("source_rule_id"), "category": cand["category"]})
            else:
                raw_findings.append(cand)

    analyzer_statuses["deterministic_ast_and_config"] = {
        "status": "reviewed_confirmed_findings" if (ast_count + cfg_count) else "reviewed_no_findings",
        "notes": f"Analyzed {len(intel['indexed_files'])} file(s): {ast_count} code candidate(s), {cfg_count} config/CI/secret candidate(s), {len(suppressed)} inline-suppressed.",
    }

    if enable_semgrep:
        sg_status, sg_note, sg_findings = run_optional_semgrep(repo_root, intel.get("scope_paths", []))
        analyzer_statuses["semgrep"] = {"status": sg_status, "notes": sg_note}
        if sg_status in {"skipped_unavailable", "analysis_failed"}:
            limitations.append({"component": "semgrep", "status": sg_status, "reason": sg_note or "unavailable"})
        raw_findings.extend(sg_findings)

    osv_status, osv_note, osv_findings = run_osv_scan(intel, allow_network=allow_network_osv)
    analyzer_statuses["osv_dependency_advisories"] = {"status": osv_status, "notes": osv_note}
    if osv_status in {"skipped_unavailable", "analysis_failed"}:
        limitations.append({"component": "osv", "status": osv_status, "reason": osv_note or "unavailable"})
    raw_findings.extend(osv_findings)

    normalized = normalize_and_deduplicate(raw_findings)
    return {
        "candidates": normalized,
        "suppressed": suppressed,
        "analyzer_statuses": analyzer_statuses,
        "limitations": limitations,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="RIVEN Phase 2: Deterministic Security Scan")
    parser.add_argument("repo", help="Path to target repository")
    parser.add_argument("--recon", default=None, help="Path to recon JSON (optional)")
    parser.add_argument("--no-network", action="store_true", help="Disable outbound OSV API lookups")
    parser.add_argument("--no-semgrep", action="store_true", help="Skip Semgrep even if installed")
    parser.add_argument("--include-tests", action="store_true", help="Also scan test files")
    parser.add_argument("--output", default=None, help="Write JSON output to file")
    args = parser.parse_args()

    repo = Path(args.repo)
    intel = json.loads(Path(args.recon).read_text(encoding="utf-8")) if args.recon else run_recon(repo)
    res = run_deterministic_scan(
        repo, intel, allow_network_osv=not args.no_network, enable_semgrep=not args.no_semgrep, include_tests=args.include_tests
    )
    text = json.dumps(res, indent=2)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    else:
        print(text)


if __name__ == "__main__":
    main()
