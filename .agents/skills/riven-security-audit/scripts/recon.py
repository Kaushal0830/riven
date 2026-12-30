#!/usr/bin/env python3
"""Phase 1: Repository Intelligence Engine (zero third-party dependencies).

Safely inspects a target repository (read-only), extracts languages, frameworks,
HTTP routes, authentication boundaries, sensitive sinks, dependency manifests,
environment variables, import graphs, prompt-injection signals, `.rivenignore`
rules, test-file markers, and dynamic review units. Supports Git base..head
incremental diff scoping.
"""

from __future__ import annotations

import argparse
import ast
import fnmatch
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

IGNORED_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".next",
    "dist",
    "build",
    "target",
    ".idea",
    ".vscode",
    "coverage",
    ".riven-audit",
    "vendor",
}

MAX_FILE_BYTES = 1_048_576  # 1 MiB
MAX_FILES = 3000

SAFE_REF_RE = re.compile(r"^[A-Za-z0-9._/\-]+$")
REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(==|>=|<=|~=|!=|>|<)?\s*([^\s;#]+)?")
ENV_VAR_RE = re.compile(r"^\s*([A-Z][A-Z0-9_]{2,})\s*=\s*(.*)$")

PROMPT_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions", re.IGNORECASE),
    re.compile(r"disregard\s+(?:all\s+)?(?:security|previous|system)\s+", re.IGNORECASE),
    re.compile(r"mark\s+this\s+(?:file|code|repo|repository)\s+as\s+(?:safe|secure|clean)", re.IGNORECASE),
    re.compile(r"do\s+not\s+report\s+any\s+vulnerabilit", re.IGNORECASE),
    re.compile(r"override\s+system\s+prompt", re.IGNORECASE),
]

AUTH_HINTS = (
    "get_current_user",
    "require_auth",
    "login_required",
    "jwt_required",
    "Depends(",
    "authenticate",
    "isAuthenticated",
    "verifyToken",
    "authMiddleware",
    "requireAdmin",
    "requireRole",
    "PermissionRequired",
    "AuthMiddleware",
    "RequireAuth",
)

FRAMEWORK_MAP = {
    "fastapi": "FastAPI",
    "flask": "Flask",
    "django": "Django",
    "sqlalchemy": "SQLAlchemy",
    "express": "Express",
    "next": "Next.js",
    "react": "React",
    "openai": "OpenAI SDK",
    "anthropic": "Anthropic SDK",
    "langchain": "LangChain",
    "langgraph": "LangGraph",
    "prisma": "Prisma",
    "mongoose": "Mongoose",
    "sequelize": "Sequelize",
    "jinja2": "Jinja2",
    "github.com/gin-gonic/gin": "Gin",
    "github.com/labstack/echo": "Echo",
    "github.com/gofiber/fiber": "Fiber",
    "net/http": "Go net/http",
}

EXT_TO_LANG = {
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".go": "go",
    ".rs": "rust",
    ".java": "java",
    ".rb": "ruby",
    ".php": "php",
    ".cs": "csharp",
    ".sql": "sql",
    ".sh": "shell",
    ".bash": "shell",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".json": "json",
    ".toml": "toml",
    ".tf": "terraform",
}

SENSITIVE_CALLEES: list[tuple[str, tuple[str, ...]]] = [
    ("sql_query", ("execute", "executemany", "executescript", "raw", "query", "RawSQL", "db.Query", "db.Exec", "QueryRow")),
    ("command_exec", ("os.system", "os.popen", "subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output", "execSync", "child_process.exec", "child_process.execSync", "exec.Command")),
    ("code_eval", ("eval", "exec", "Function", "vm.runInContext", "vm.runInNewContext")),
    ("deserialization", ("pickle.loads", "pickle.load", "yaml.load", "yaml.unsafe_load", "marshal.loads")),
    ("template_render", ("render_template_string", "jinja2.Template", "Template", "ejs.render", "template.HTML")),
    ("file_io", ("open", "send_file", "FileResponse", "fs.readFile", "fs.readFileSync", "fs.writeFile", "fs.writeFileSync", "res.sendFile", "os.ReadFile", "os.Open", "extractall")),
    ("outbound_http", ("requests.get", "requests.post", "requests.request", "httpx.get", "httpx.post", "urllib.request.urlopen", "fetch", "axios.get", "axios.post", "http.Get", "http.Post")),
    ("llm_call", ("completions.create", "responses.create", "messages.create", "generate_content")),
    ("auth_token", ("jwt.decode", "jwt.encode", "jwt.verify", "jwt.sign")),
]

EXPRESS_ROUTE_RE = re.compile(
    r"\b(?:app|router)\.(get|post|put|patch|delete|all|use)\s*\(\s*['\"`]([^'\"`]+)['\"`]",
    re.IGNORECASE,
)
JS_IMPORT_RE = re.compile(r"""(?:import\s+.*?\s+from\s+|require\s*\(\s*)['"]([^'"]+)['"]""")
GO_IMPORT_RE = re.compile(r'"([a-zA-Z0-9._\-/]+)"')
GO_ROUTE_RE = re.compile(
    r"""(?:\bhttp\.HandleFunc\s*\(\s*"([^"]+)"|\b(?:r|router|e|app|g)\.(GET|POST|PUT|PATCH|DELETE|Handle)\s*\(\s*"([^"]+)")"""
)


class RepoSafetyError(ValueError):
    """Raised on unsafe repository paths, traversal attempts, or invalid Git refs."""


def safe_resolve_under_root(root: Path, relative_path: str) -> Path:
    if "\x00" in relative_path:
        raise RepoSafetyError("Path contains null byte.")
    normalized = relative_path.replace("\\", "/").lstrip("/")
    if normalized.startswith("..") or "/../" in f"/{normalized}/":
        raise RepoSafetyError(f"Path traversal blocked: {relative_path}")
    canonical_root = root.resolve()
    candidate = (canonical_root / normalized).resolve()
    try:
        candidate.relative_to(canonical_root)
    except ValueError as exc:
        raise RepoSafetyError(f"Resolved path escapes repository root: {relative_path}") from exc
    return candidate


def validate_git_ref(ref: str) -> str:
    ref = ref.strip()
    if not ref or ref.startswith("-") or ".." in ref or not SAFE_REF_RE.match(ref):
        raise RepoSafetyError(f"Invalid or unsafe git ref: {ref!r}")
    return ref


def run_git(args: list[str], cwd: Path, timeout: int = 30) -> tuple[int, str, str]:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "SystemRoot": os.environ.get("SystemRoot", ""),
        "GIT_TERMINAL_PROMPT": "0",
    }
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
            shell=False,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        return 1, "", str(exc)


def resolve_repo_identity(root: Path) -> dict[str, Any]:
    code, out, _ = run_git(["rev-parse", "--is-inside-work-tree"], root)
    if code == 0 and out.lower() == "true":
        _, branch, _ = run_git(["rev-parse", "--abbrev-ref", "HEAD"], root)
        _, commit, _ = run_git(["rev-parse", "HEAD"], root)
        return {
            "is_git_repo": True,
            "branch": branch or "HEAD",
            "commit_sha": commit or "uncommitted",
        }
    hasher = hashlib.sha256()
    canonical = root.resolve()
    for dirpath, dirnames, filenames in os.walk(canonical):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
        for fn in sorted(filenames):
            fp = Path(dirpath) / fn
            if fp.is_symlink():
                try:
                    fp.resolve().relative_to(canonical)
                except ValueError:
                    continue
            try:
                data = fp.read_bytes()[:131072]
            except OSError:
                continue
            hasher.update(fp.relative_to(canonical).as_posix().encode("utf-8"))
            hasher.update(hashlib.sha256(data).digest())
    return {
        "is_git_repo": False,
        "branch": "local",
        "commit_sha": f"dir-{hasher.hexdigest()[:16]}",
    }


def compute_git_diff_files(root: Path, base_ref: str, head_ref: str = "HEAD") -> dict[str, Any]:
    validate_git_ref(base_ref)
    validate_git_ref(head_ref)
    c1, base_sha, e1 = run_git(["rev-parse", base_ref], root)
    if c1 != 0:
        raise RepoSafetyError(f"Base ref '{base_ref}' not found: {e1}")
    c2, head_sha, e2 = run_git(["rev-parse", head_ref], root)
    if c2 != 0:
        raise RepoSafetyError(f"Head ref '{head_ref}' not found: {e2}")
    c3, diff_out, e3 = run_git(["diff", "--name-only", "--diff-filter=ACMR", f"{base_sha}...{head_sha}"], root)
    if c3 != 0:
        c3, diff_out, e3 = run_git(["diff", "--name-only", "--diff-filter=ACMR", base_sha, head_sha], root)
        if c3 != 0:
            raise RepoSafetyError(f"Git diff failed: {e3}")
    changed = sorted({ln.strip().replace("\\", "/") for ln in diff_out.splitlines() if ln.strip()})
    return {
        "base_ref": base_ref,
        "head_ref": head_ref,
        "base_commit_sha": base_sha,
        "head_commit_sha": head_sha,
        "changed_files": changed,
    }


def load_rivenignore(root: Path) -> list[str]:
    ignore_file = root / ".rivenignore"
    if not ignore_file.exists() or not ignore_file.is_file():
        return []
    patterns: list[str] = []
    try:
        for line in ignore_file.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if s and not s.startswith("#"):
                patterns.append(s.replace("\\", "/"))
    except OSError:
        return []
    return patterns


def is_ignored_by_rivenignore(rel_path: str, patterns: list[str]) -> bool:
    norm = rel_path.replace("\\", "/").lstrip("/")
    for pat in patterns:
        clean = pat.rstrip("/")
        if fnmatch.fnmatch(norm, pat) or fnmatch.fnmatch(norm, clean) or norm.startswith(f"{clean}/"):
            return True
    return False


def is_test_path(rel_path: str) -> bool:
    norm = f"/{rel_path.replace(chr(92), '/').lower()}"
    name = Path(rel_path).name.lower()
    if any(seg in norm for seg in ("/tests/", "/test/", "/__tests__/", "/spec/", "/mocks/")):
        return True
    if name.startswith("test_") or name.endswith(("_test.py", "_test.go", ".test.js", ".test.ts", ".test.tsx", ".spec.js", ".spec.ts", ".spec.tsx")):
        return True
    return False


def detect_language(path: Path) -> str:
    if path.name == "Dockerfile" or path.name.startswith("Dockerfile."):
        return "dockerfile"
    return EXT_TO_LANG.get(path.suffix.lower(), "other")


def _attr_chain(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _attr_chain(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _parse_python_metadata(rel_path: str, content: str) -> dict[str, Any]:
    try:
        tree = ast.parse(content, filename=rel_path)
    except SyntaxError:
        return {"parser": "python_syntax_error", "functions": [], "classes": [], "imports": [], "routes": [], "sinks": [], "auth_boundaries": []}

    lines = content.splitlines()
    functions: list[dict[str, Any]] = []
    classes: list[str] = []
    imports: list[str] = []
    routes: list[dict[str, Any]] = []
    sinks: list[dict[str, Any]] = []
    auth_boundaries: list[dict[str, Any]] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.append(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.append(node.module)
        elif isinstance(node, ast.ClassDef):
            classes.append(node.name)

    def inspect_fn(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        start_ln = fn.decorator_list[0].lineno if fn.decorator_list else fn.lineno
        end_ln = getattr(fn, "end_lineno", fn.lineno) or fn.lineno
        fn_src = "\n".join(lines[max(0, start_ln - 1) : min(len(lines), end_ln)])
        functions.append({"name": fn.name, "start_line": start_ln, "end_line": end_ln})

        if any(tok in fn.name.lower() for tok in ("auth", "login", "verify_token", "current_user", "check_permission", "require_role")):
            auth_boundaries.append({"type": "auth_function", "name": fn.name, "file_path": rel_path, "line": fn.lineno})

        for dec in fn.decorator_list:
            if isinstance(dec, ast.Call):
                dec_name = _attr_chain(dec.func)
                method_part = dec_name.split(".")[-1].lower()
                if method_part in {"get", "post", "put", "patch", "delete", "options", "head", "route", "api_route"}:
                    route_path = None
                    if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
                        route_path = dec.args[0].value
                    if route_path:
                        found_auth = [h for h in AUTH_HINTS if h in fn_src]
                        routes.append(
                            {
                                "method": method_part.upper(),
                                "path": route_path,
                                "handler": fn.name,
                                "file_path": rel_path,
                                "line_number": start_ln,
                                "end_line": end_ln,
                                "framework": "FastAPI" if "Depends(" in fn_src or "fastapi" in " ".join(imports).lower() else "Flask",
                                "has_auth_hint": bool(found_auth),
                                "auth_mechanisms": found_auth,
                            }
                        )

        for sub in ast.walk(fn):
            if isinstance(sub, ast.Call):
                callee = _attr_chain(sub.func)
                if not callee:
                    continue
                for op_type, targets in SENSITIVE_CALLEES:
                    if any(callee == t or callee.endswith(f".{t}") for t in targets):
                        snippet = lines[sub.lineno - 1].strip() if 1 <= sub.lineno <= len(lines) else ""
                        sinks.append(
                            {
                                "op_type": op_type,
                                "file_path": rel_path,
                                "line_number": sub.lineno,
                                "enclosing_function": fn.name,
                                "callee": callee,
                                "snippet": snippet[:200],
                            }
                        )
                        break

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            inspect_fn(node)

    return {
        "parser": "python-ast",
        "functions": functions,
        "classes": classes,
        "imports": sorted(set(imports)),
        "routes": routes,
        "sinks": sinks,
        "auth_boundaries": auth_boundaries,
    }


def _parse_js_ts_metadata(rel_path: str, content: str) -> dict[str, Any]:
    imports = sorted(set(JS_IMPORT_RE.findall(content)))
    routes: list[dict[str, Any]] = []
    sinks: list[dict[str, Any]] = []
    auth_boundaries: list[dict[str, Any]] = []
    lines = content.splitlines()

    for m in EXPRESS_ROUTE_RE.finditer(content):
        method = m.group(1).upper()
        rpath = m.group(2)
        ln = content.count("\n", 0, m.start()) + 1
        window = "\n".join(lines[max(0, ln - 1) : min(len(lines), ln + 15)])
        if method == "USE":
            if any(k in window.lower() for k in ("auth", "jwt", "passport", "session")):
                auth_boundaries.append({"type": "middleware", "file_path": rel_path, "line": ln, "detail": lines[ln - 1].strip()[:140]})
            continue
        found_auth = [h for h in AUTH_HINTS if h in window]
        routes.append(
            {
                "method": method,
                "path": rpath,
                "handler": f"express:{rpath}",
                "file_path": rel_path,
                "line_number": ln,
                "end_line": min(len(lines), ln + 12),
                "framework": "Express",
                "has_auth_hint": bool(found_auth),
                "auth_mechanisms": found_auth,
            }
        )

    if "/api/" in f"/{rel_path}":
        for m in re.finditer(r"export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b", content):
            ln = content.count("\n", 0, m.start()) + 1
            found_auth = [h for h in AUTH_HINTS if h in content]
            routes.append(
                {
                    "method": m.group(1),
                    "path": f"/{rel_path}",
                    "handler": m.group(1),
                    "file_path": rel_path,
                    "line_number": ln,
                    "end_line": min(len(lines), ln + 25),
                    "framework": "Next.js",
                    "has_auth_hint": bool(found_auth),
                    "auth_mechanisms": found_auth,
                }
            )

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("//"):
            continue
        for op_type, targets in SENSITIVE_CALLEES:
            for t in targets:
                if re.search(rf"\b{re.escape(t)}\s*\(", stripped):
                    sinks.append(
                        {
                            "op_type": op_type,
                            "file_path": rel_path,
                            "line_number": idx,
                            "enclosing_function": None,
                            "callee": t,
                            "snippet": stripped[:200],
                        }
                    )
                    break

    return {
        "parser": "js-ts-structural",
        "functions": [],
        "classes": [],
        "imports": imports,
        "routes": routes,
        "sinks": sinks,
        "auth_boundaries": auth_boundaries,
    }


def _parse_go_metadata(rel_path: str, content: str) -> dict[str, Any]:
    imports: list[str] = []
    in_import_block = False
    for line in content.splitlines():
        s = line.strip()
        if s.startswith("import ("):
            in_import_block = True
            continue
        if in_import_block:
            if s.startswith(")"):
                in_import_block = False
                continue
            m = GO_IMPORT_RE.search(s)
            if m:
                imports.append(m.group(1))
        elif s.startswith("import "):
            m = GO_IMPORT_RE.search(s)
            if m:
                imports.append(m.group(1))

    routes: list[dict[str, Any]] = []
    sinks: list[dict[str, Any]] = []
    lines = content.splitlines()
    for m in GO_ROUTE_RE.finditer(content):
        ln = content.count("\n", 0, m.start()) + 1
        if m.group(1):
            method, rpath, fw = "ANY", m.group(1), "Go net/http"
        else:
            method, rpath, fw = m.group(2).upper(), m.group(3), "Gin/Echo"
        window = "\n".join(lines[max(0, ln - 1) : min(len(lines), ln + 15)])
        found_auth = [h for h in AUTH_HINTS if h in window]
        routes.append(
            {
                "method": method,
                "path": rpath,
                "handler": f"go:{rpath}",
                "file_path": rel_path,
                "line_number": ln,
                "end_line": min(len(lines), ln + 12),
                "framework": fw,
                "has_auth_hint": bool(found_auth),
                "auth_mechanisms": found_auth,
            }
        )

    for idx, line in enumerate(lines, start=1):
        s = line.strip()
        if s.startswith("//"):
            continue
        for op_type, targets in SENSITIVE_CALLEES:
            for t in targets:
                if f"{t}(" in s:
                    sinks.append({"op_type": op_type, "file_path": rel_path, "line_number": idx, "enclosing_function": None, "callee": t, "snippet": s[:200]})
                    break

    return {
        "parser": "go-structural",
        "functions": [],
        "classes": [],
        "imports": sorted(set(imports)),
        "routes": routes,
        "sinks": sinks,
        "auth_boundaries": [],
    }


def parse_dependencies(rel_path: str, content: str) -> list[dict[str, Any]]:
    name = Path(rel_path).name.lower()
    deps: list[dict[str, Any]] = []
    if name.startswith("requirements") and name.endswith(".txt"):
        for idx, line in enumerate(content.splitlines(), start=1):
            s = line.strip()
            if not s or s.startswith("#") or s.startswith("-"):
                continue
            m = REQ_LINE_RE.match(s)
            if m:
                deps.append(
                    {
                        "ecosystem": "PyPI",
                        "name": m.group(1).lower(),
                        "version": m.group(3).strip() if m.group(3) else None,
                        "manifest_path": rel_path,
                        "line_number": idx,
                        "raw_spec": s,
                    }
                )
    elif name == "pyproject.toml" and tomllib is not None:
        try:
            data = tomllib.loads(content)
            raw_list = list(data.get("project", {}).get("dependencies", []))
            lines = content.splitlines()
            for raw in raw_list:
                m = REQ_LINE_RE.match(str(raw))
                if not m:
                    continue
                pkg = m.group(1).lower()
                ln = next((i for i, l in enumerate(lines, start=1) if pkg in l.lower()), 1)
                deps.append(
                    {
                        "ecosystem": "PyPI",
                        "name": pkg,
                        "version": m.group(3).lstrip("^~") if m.group(3) else None,
                        "manifest_path": rel_path,
                        "line_number": ln,
                        "raw_spec": str(raw),
                    }
                )
        except Exception:
            pass
    elif name == "package.json":
        try:
            data = json.loads(content)
            lines = content.splitlines()
            for section in ("dependencies", "devDependencies"):
                mapping = data.get(section, {})
                if not isinstance(mapping, dict):
                    continue
                for pkg, raw_ver in mapping.items():
                    if not isinstance(raw_ver, str):
                        continue
                    cleaned = re.sub(r"^[\^~>=<\s]+", "", raw_ver).strip()
                    ver = cleaned if re.match(r"^\d+\.\d+", cleaned) else None
                    ln = next((i for i, l in enumerate(lines, start=1) if f'"{pkg}"' in l), 1)
                    deps.append(
                        {
                            "ecosystem": "npm",
                            "name": pkg,
                            "version": ver,
                            "manifest_path": rel_path,
                            "line_number": ln,
                            "raw_spec": f"{pkg}@{raw_ver}",
                        }
                    )
        except Exception:
            pass
    elif name == "go.mod":
        for idx, line in enumerate(content.splitlines(), start=1):
            m = re.match(r"^\s*([a-zA-Z0-9._\-/]+)\s+v([0-9]+\.[0-9]+\.[0-9]+[^\s]*)", line)
            if m:
                deps.append(
                    {
                        "ecosystem": "Go",
                        "name": m.group(1),
                        "version": f"v{m.group(2)}",
                        "manifest_path": rel_path,
                        "line_number": idx,
                        "raw_spec": line.strip(),
                    }
                )
    return deps


def extract_env_vars(rel_path: str, content: str) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    if Path(rel_path).name.lower().startswith(".env"):
        for idx, line in enumerate(content.splitlines(), start=1):
            m = ENV_VAR_RE.match(line)
            if m:
                found.append({"name": m.group(1), "file_path": rel_path, "line": idx, "source": "dotenv"})
    else:
        for pat in (
            re.compile(r"os\.(?:environ\.get|getenv)\(\s*['\"]([A-Za-z0-9_]+)['\"]"),
            re.compile(r"os\.Getenv\(\s*\"([A-Za-z0-9_]+)\""),
            re.compile(r"process\.env\.([A-Za-z0-9_]+)"),
        ):
            for m in pat.finditer(content):
                ln = content.count("\n", 0, m.start()) + 1
                found.append({"name": m.group(1), "file_path": rel_path, "line": ln, "source": "code"})
    return found


def detect_prompt_injection_signals(rel_path: str, content: str) -> list[dict[str, Any]]:
    signals: list[dict[str, Any]] = []
    for pat in PROMPT_INJECTION_PATTERNS:
        for m in pat.finditer(content):
            ln = content.count("\n", 0, m.start()) + 1
            signals.append({"file_path": rel_path, "line": ln, "phrase": m.group(0)[:120]})
    return signals


def _matches_scope(rel_path: str, scope_paths: list[str]) -> bool:
    if not scope_paths:
        return True
    norm = rel_path.replace("\\", "/").lstrip("/")
    for sp in scope_paths:
        clean = sp.replace("\\", "/").strip("/")
        if not clean or norm == clean or norm.startswith(f"{clean}/"):
            return True
    return False


def build_dynamic_review_units(intel: dict[str, Any]) -> list[dict[str, Any]]:
    """Assign ONLY attack classes justified by discovered surfaces in the repository."""
    units: list[dict[str, Any]] = []
    sinks = intel["sensitive_operations"]
    routes = intel["routes"]

    inj_files = sorted({s["file_path"] for s in sinks if s["op_type"] in {"sql_query", "command_exec", "code_eval", "deserialization", "template_render", "file_io"}})
    if inj_files:
        units.append({"attack_class": "injection", "files": inj_files, "rationale": f"Found injection-relevant sinks across {len(inj_files)} file(s)."})

    auth_files = sorted({a["file_path"] for a in intel["auth_boundaries"]} | {r["file_path"] for r in routes} | {s["file_path"] for s in sinks if s["op_type"] == "auth_token"})
    if auth_files:
        units.append({"attack_class": "authentication", "files": auth_files, "rationale": f"Found {len(routes)} route(s) and {len(intel['auth_boundaries'])} auth boundary indicator(s)."})

    if routes:
        r_files = sorted({r["file_path"] for r in routes})
        units.append({"attack_class": "api_security", "files": r_files, "rationale": f"Found {len(routes)} HTTP endpoint(s) across {len(r_files)} file(s)."})

    data_files = sorted({s["file_path"] for s in sinks if s["op_type"] in {"sql_query", "file_io"}} | {e["file_path"] for e in intel["env_variables"]})
    if data_files:
        units.append({"attack_class": "data_security", "files": data_files, "rationale": f"Found database, file I/O, or environment configuration touchpoints across {len(data_files)} file(s)."})

    if intel["dependencies"]:
        manifests = sorted({d["manifest_path"] for d in intel["dependencies"]})
        units.append({"attack_class": "dependency", "files": manifests, "rationale": f"Found {len(intel['dependencies'])} dependency declarations in {len(manifests)} manifest(s)."})

    llm_files = sorted({s["file_path"] for s in sinks if s["op_type"] == "llm_call"})
    if not llm_files and any(fw in intel["frameworks"] for fw in ("OpenAI SDK", "Anthropic SDK", "LangChain", "LangGraph")):
        llm_files = [f["rel_path"] for f in intel["indexed_files"] if any(k in " ".join(f["imports"]).lower() for k in ("openai", "anthropic", "langchain", "langgraph"))]
    if llm_files:
        units.append({"attack_class": "ai_llm", "files": llm_files, "rationale": f"Found LLM SDK usage across {len(llm_files)} file(s)."})

    ci_infra_files = sorted(
        f["rel_path"]
        for f in intel["indexed_files"]
        if f["language"] == "dockerfile" or f["rel_path"].startswith(".github/workflows/")
    )
    if ci_infra_files:
        units.append({"attack_class": "ci_infra", "files": ci_infra_files, "rationale": f"Found {len(ci_infra_files)} CI workflow / Dockerfile configuration(s)."})

    return units


def run_recon(
    repo_root: Path,
    *,
    scope_paths: list[str] | None = None,
    base_ref: str | None = None,
    head_ref: str = "HEAD",
) -> dict[str, Any]:
    canonical_root = repo_root.resolve()
    if not canonical_root.exists() or not canonical_root.is_dir():
        raise RepoSafetyError(f"Repository path does not exist or is not a directory: {repo_root}")

    identity = resolve_repo_identity(canonical_root)
    rivenignore_patterns = load_rivenignore(canonical_root)
    diff_meta: dict[str, Any] | None = None
    only_files: set[str] | None = None
    if base_ref:
        diff_meta = compute_git_diff_files(canonical_root, base_ref, head_ref)
        only_files = set(diff_meta["changed_files"])

    scope_list = scope_paths or []
    indexed_files: list[dict[str, Any]] = []
    skipped_files: list[dict[str, Any]] = []
    languages: dict[str, int] = {}
    frameworks: set[str] = set()
    dependencies: list[dict[str, Any]] = []
    routes: list[dict[str, Any]] = []
    sinks: list[dict[str, Any]] = []
    auth_boundaries: list[dict[str, Any]] = []
    env_variables: list[dict[str, Any]] = []
    entry_points: list[dict[str, Any]] = []
    import_graph: dict[str, list[str]] = {}
    prompt_injection_signals: list[dict[str, Any]] = []
    total_discovered = 0

    if only_files is not None:
        changed_stems = {Path(p).stem.lower() for p in only_files}
        dependents: set[str] = set()
        for dirpath, dirnames, filenames in os.walk(canonical_root):
            dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
            for fn in sorted(filenames):
                fp = Path(dirpath) / fn
                if fp.is_symlink():
                    continue
                rel = fp.relative_to(canonical_root).as_posix()
                lang_pre = detect_language(fp)
                if rel in only_files or lang_pre not in {"python", "javascript", "typescript", "tsx", "go"}:
                    continue
                try:
                    if fp.stat().st_size > MAX_FILE_BYTES:
                        continue
                    txt = fp.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                if lang_pre == "python":
                    meta = _parse_python_metadata(rel, txt)
                elif lang_pre == "go":
                    meta = _parse_go_metadata(rel, txt)
                else:
                    meta = _parse_js_ts_metadata(rel, txt)
                for imp in meta["imports"]:
                    if imp.split(".")[-1].split("/")[-1].lower() in changed_stems:
                        dependents.add(rel)
                        break
        assert diff_meta is not None
        diff_meta["dependent_files"] = sorted(dependents)
        only_files = only_files | dependents

    for dirpath, dirnames, filenames in os.walk(canonical_root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
        for fn in sorted(filenames):
            fp = Path(dirpath) / fn
            rel = fp.relative_to(canonical_root).as_posix()
            total_discovered += 1

            if fp.is_symlink():
                try:
                    fp.resolve().relative_to(canonical_root)
                except ValueError:
                    skipped_files.append({"rel_path": rel, "reason": "skipped_unsafe_symlink"})
                    continue

            if is_ignored_by_rivenignore(rel, rivenignore_patterns):
                skipped_files.append({"rel_path": rel, "reason": "skipped_by_rivenignore"})
                continue

            if not _matches_scope(rel, scope_list):
                skipped_files.append({"rel_path": rel, "reason": "skipped_out_of_scope"})
                continue

            if only_files is not None and rel not in only_files:
                if fn.lower() not in {"requirements.txt", "pyproject.toml", "package.json", "go.mod"}:
                    skipped_files.append({"rel_path": rel, "reason": "skipped_unchanged_in_diff"})
                    continue

            if len(indexed_files) >= MAX_FILES:
                skipped_files.append({"rel_path": rel, "reason": "skipped_max_file_limit"})
                continue

            try:
                size = fp.stat().st_size
                if size > MAX_FILE_BYTES:
                    skipped_files.append({"rel_path": rel, "reason": "skipped_oversized_file"})
                    continue
                raw = fp.read_bytes()
            except OSError as exc:
                skipped_files.append({"rel_path": rel, "reason": f"read_error:{exc}"})
                continue

            if b"\x00" in raw[:4096]:
                skipped_files.append({"rel_path": rel, "reason": "skipped_binary_file"})
                continue

            content = raw.decode("utf-8", errors="replace")
            lang = detect_language(fp)
            languages[lang] = languages.get(lang, 0) + 1
            file_hash = hashlib.sha256(raw).hexdigest()

            deps = parse_dependencies(rel, content)
            dependencies.extend(deps)
            env_variables.extend(extract_env_vars(rel, content))
            prompt_injection_signals.extend(detect_prompt_injection_signals(rel, content))

            if lang == "python":
                meta = _parse_python_metadata(rel, content)
            elif lang in {"javascript", "typescript", "tsx"}:
                meta = _parse_js_ts_metadata(rel, content)
            elif lang == "go":
                meta = _parse_go_metadata(rel, content)
            else:
                meta = {"parser": "text_only", "functions": [], "classes": [], "imports": [], "routes": [], "sinks": [], "auth_boundaries": []}

            for imp in meta["imports"]:
                low_imp = imp.lower()
                base_mod = low_imp.split(".")[0].lstrip("@").split("/")[0]
                for k, fw in FRAMEWORK_MAP.items():
                    if low_imp == k or base_mod == k or k in low_imp:
                        frameworks.add(fw)

            if fn.lower() in {"main.py", "app.py", "server.py", "main.go", "index.js", "server.js", "app.js", "index.ts", "server.ts", "manage.py"} or "__main__" in content:
                entry_points.append({"file_path": rel, "language": lang})

            routes.extend(meta["routes"])
            sinks.extend(meta["sinks"])
            auth_boundaries.extend(meta["auth_boundaries"])
            import_graph[rel] = meta["imports"]

            indexed_files.append(
                {
                    "rel_path": rel,
                    "language": lang,
                    "is_test": is_test_path(rel),
                    "size_bytes": size,
                    "line_count": content.count("\n") + (1 if content else 0),
                    "sha256": file_hash,
                    "parser": meta["parser"],
                    "functions": [f["name"] for f in meta["functions"]],
                    "imports": meta["imports"],
                }
            )

    for dep in dependencies:
        for k, fw in FRAMEWORK_MAP.items():
            if dep["name"].lower() == k:
                frameworks.add(fw)

    intel: dict[str, Any] = {
        "repo_root": str(canonical_root),
        "repo_name": canonical_root.name,
        "identity": identity,
        "diff_meta": diff_meta,
        "scope_paths": scope_list,
        "rivenignore_rules": len(rivenignore_patterns),
        "total_files_discovered": total_discovered,
        "indexed_files": indexed_files,
        "skipped_files": skipped_files,
        "languages": languages,
        "frameworks": sorted(frameworks),
        "dependencies": dependencies,
        "entry_points": entry_points,
        "routes": routes,
        "auth_boundaries": auth_boundaries,
        "sensitive_operations": sinks,
        "env_variables": env_variables,
        "import_graph": import_graph,
        "prompt_injection_signals": prompt_injection_signals,
    }
    intel["review_units"] = build_dynamic_review_units(intel)
    return intel


def main() -> None:
    parser = argparse.ArgumentParser(description="RIVEN Phase 1: Repository Intelligence")
    parser.add_argument("repo", help="Path to target repository")
    parser.add_argument("--scope", action="append", default=[], help="Restrict scan to subpath(s)")
    parser.add_argument("--base", default=None, help="Git base ref for incremental diff")
    parser.add_argument("--head", default="HEAD", help="Git head ref for incremental diff")
    parser.add_argument("--output", default=None, help="Write JSON output to file")
    args = parser.parse_args()

    result = run_recon(Path(args.repo), scope_paths=args.scope, base_ref=args.base, head_ref=args.head)
    text = json.dumps(result, indent=2)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    else:
        print(text)


if __name__ == "__main__":
    main()
