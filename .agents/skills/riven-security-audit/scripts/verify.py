#!/usr/bin/env python3
"""Phase 3: Independent On-Disk Evidence & Mitigating-Control Verifier.

Independently challenges every candidate finding (both deterministic and
AI-agent-proposed) against verbatim source files on disk. Rejects hallucinated
paths, out-of-range lines, and mitigated safe controls. Enforces the strict
confirmation gate: an AI-only finding is NEVER auto-confirmed solely from
existence checks.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

from recon import RepoSafetyError, safe_resolve_under_root


def verify_candidate(finding: dict[str, Any], repo_root: Path, intel: dict[str, Any]) -> dict[str, Any]:
    rel_path = str(finding.get("file_path", "")).replace("\\", "/").lstrip("/")
    start_line = int(finding.get("start_line", 0))
    end_line = int(finding.get("end_line", start_line))
    category = str(finding.get("category", "")).lower()
    source_tool = str(finding.get("source_tool", "unknown"))

    try:
        resolved = safe_resolve_under_root(repo_root, rel_path)
    except RepoSafetyError as exc:
        return _record(
            finding,
            verdict="rejected",
            code_exists=False,
            lines_valid=False,
            reachable=False,
            unsupported=[f"Unsafe or invalid file path: {exc}"],
            reasoning=f"Rejected: reported path `{rel_path}` failed canonical path safety check.",
        )

    if not resolved.exists() or not resolved.is_file():
        return _record(
            finding,
            verdict="rejected",
            code_exists=False,
            lines_valid=False,
            reachable=False,
            unsupported=[f"File `{rel_path}` does not exist in target repository."],
            reasoning=f"Rejected: file `{rel_path}` not found on disk.",
        )

    try:
        content = resolved.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return _record(
            finding,
            verdict="needs_validation",
            code_exists=True,
            lines_valid=False,
            reachable=None,
            unsupported=[f"Could not read file: {exc}"],
            reasoning=f"File `{rel_path}` could not be read for line verification.",
        )

    lines = content.splitlines()
    if start_line < 1 or start_line > len(lines):
        return _record(
            finding,
            verdict="rejected",
            code_exists=True,
            lines_valid=False,
            reachable=False,
            unsupported=[f"start_line {start_line} out of bounds (file has {len(lines)} lines)."],
            reasoning=f"Rejected: line {start_line} does not exist in `{rel_path}` ({len(lines)} lines).",
        )

    clamped_end = min(len(lines), max(start_line, end_line))
    lo = max(1, start_line - 1)
    hi = min(len(lines), clamped_end + 1)
    raw_window = lines[max(0, start_line - 3) : min(len(lines), clamped_end + 3)]
    code_only = [ln for ln in raw_window if not ln.lstrip().startswith(("#", "//", "/*", "*"))]
    window = "\n".join(code_only)
    verbatim_evidence = "\n".join(f"{i}: {lines[i - 1]}" for i in range(lo, hi + 1))

    if category == "hardcoded_secret":
        verbatim_evidence = re.sub(
            r"(['\"])[A-Za-z0-9_\-/+=.@!#$%^&*]{8,}(['\"])",
            r"\1[REDACTED_SECRET]\2",
            verbatim_evidence,
        )
        verbatim_evidence = re.sub(
            r"://([^:\s/'\"]+):([^@\s/'\"]+)@",
            r"://\1:[REDACTED_SECRET]@",
            verbatim_evidence,
        )

    # Reachability check via discovered routes, entry points, or imports
    routes = intel.get("routes", [])
    entry_points = intel.get("entry_points", [])
    import_graph = intel.get("import_graph", {})
    reachable: bool | None = (
        True
        if (
            any(r["file_path"] == rel_path for r in routes)
            or any(ep["file_path"] == rel_path for ep in entry_points)
            or any(Path(rel_path).stem in " ".join(imps) for imps in import_graph.values())
            or category == "vulnerable_dependency"
        )
        else None
    )

    controls_present: list[str] = []
    unsupported: list[str] = []

    if category == "sql_injection":
        has_dynamic = bool(re.search(r"(f['\"]|\+|%|\.format\(|\$\{|fmt\.Sprintf\()", window))
        has_sql = bool(re.search(r"\b(SELECT|INSERT|UPDATE|DELETE|DROP|UNION)\b", window, re.IGNORECASE))
        if not has_dynamic:
            controls_present.append("No dynamic SQL interpolation/concatenation at target lines")
            unsupported.append("Claimed dynamic SQL construction not supported by source lines")
        elif not has_sql:
            unsupported.append("No SQL statement keywords present near target lines")
    elif category == "command_injection":
        if "shell=False" in window and "os.system" not in window and "execSync" not in window:
            controls_present.append("subprocess invoked with shell=False")
        if "shlex.quote" in window:
            controls_present.append("shlex.quote escaping present")
        if not re.search(r"(os\.system|os\.popen|subprocess\.|execSync|child_process\.exec|exec\.Command)", window):
            unsupported.append("No shell execution sink present at target lines")
    elif category == "unsafe_deserialization":
        if "yaml.safe_load" in window or "SafeLoader" in window:
            controls_present.append("Safe YAML loader detected")
        if not re.search(r"(pickle\.|yaml\.|marshal\.)", window):
            unsupported.append("No unsafe deserialization sink at target lines")
    elif category == "path_traversal":
        if any(g in window for g in ("relative_to(", "secure_filename(", "os.path.basename(", "path.basename(")):
            controls_present.append("Path containment or basename sanitization detected")
    elif category == "auth_bypass":
        if "verify_signature" in window and "True" in window and "False" not in window:
            controls_present.append("JWT signature verification enabled")
    elif category in {"missing_auth", "idor"}:
        if any(t in window for t in ("get_current_user", "login_required", "require_auth", "verifyToken", "isAuthenticated")):
            controls_present.append("Authentication dependency/middleware detected")

    if controls_present:
        return _record(
            finding,
            verdict="rejected",
            code_exists=True,
            lines_valid=True,
            reachable=reachable,
            controls=controls_present,
            unsupported=unsupported,
            reasoning=f"Rejected: on-disk inspection at `{rel_path}:{start_line}` found mitigating control(s): {'; '.join(controls_present)}.",
            evidence=verbatim_evidence,
        )

    if unsupported:
        return _record(
            finding,
            verdict="rejected" if source_tool.startswith("agent:") else "needs_validation",
            code_exists=True,
            lines_valid=True,
            reachable=reachable,
            unsupported=unsupported,
            reasoning=f"Flagged unsupported claim(s): {'; '.join(unsupported)}.",
            evidence=verbatim_evidence,
        )

    # Strict gate: AI-agent candidates require independent adversarial challenge before confirmation
    if source_tool.startswith("agent:"):
        return _record(
            finding,
            verdict="needs_validation",
            code_exists=True,
            lines_valid=True,
            reachable=reachable,
            reasoning=(
                f"File and lines verified verbatim on disk (`{rel_path}:{start_line}-{clamped_end}`), "
                "but AI-originated finding requires independent adversarial challenge before marking confirmed."
            ),
            evidence=verbatim_evidence,
        )

    if float(finding.get("confidence", 0)) >= 0.80 and finding.get("finding_type", "vulnerability") == "vulnerability":
        return _record(
            finding,
            verdict="confirmed",
            code_exists=True,
            lines_valid=True,
            reachable=reachable,
            reasoning=(
                f"Confirmed: source evidence verified verbatim at `{rel_path}:{start_line}-{clamped_end}`, "
                f"sink matches `{category}`, and no local mitigating control was detected."
                + (" Route/module reachability confirmed." if reachable else " Reachability unconfirmed.")
            ),
            evidence=verbatim_evidence,
        )

    return _record(
        finding,
        verdict="needs_validation",
        code_exists=True,
        lines_valid=True,
        reachable=reachable,
        reasoning=f"Evidence verified at `{rel_path}:{start_line}-{clamped_end}`; requires manual/contextual validation.",
        evidence=verbatim_evidence,
    )


def _record(
    finding: dict[str, Any],
    *,
    verdict: str,
    code_exists: bool,
    lines_valid: bool,
    reachable: bool | None,
    reasoning: str,
    controls: list[str] | None = None,
    unsupported: list[str] | None = None,
    evidence: str | None = None,
) -> dict[str, Any]:
    updated = dict(finding)
    if evidence is not None:
        updated["code_evidence"] = evidence
    updated["verification_status"] = verdict
    records = list(updated.get("verification_records", []))
    records.append(
        {
            "verifier_type": "deterministic_evidence",
            "verdict": verdict,
            "code_exists": code_exists,
            "lines_valid": lines_valid,
            "reachable": reachable,
            "controls_present": controls or [],
            "unsupported_assumptions": unsupported or [],
            "reasoning": reasoning,
        }
    )
    updated["verification_records"] = records
    return updated


def verify_all(candidates: list[dict[str, Any]], repo_root: Path, intel: dict[str, Any]) -> list[dict[str, Any]]:
    return [verify_candidate(c, repo_root, intel) for c in candidates]


def main() -> None:
    parser = argparse.ArgumentParser(description="RIVEN Phase 3: Independent Evidence Verifier")
    parser.add_argument("repo", help="Path to target repository")
    parser.add_argument("--recon", required=True, help="Path to recon JSON")
    parser.add_argument("--candidates", required=True, help="Path to candidate findings JSON")
    parser.add_argument("--output", default=None, help="Write verified findings JSON to file")
    args = parser.parse_args()

    intel = json.loads(Path(args.recon).read_text(encoding="utf-8"))
    raw = json.loads(Path(args.candidates).read_text(encoding="utf-8"))
    cand_list = raw.get("candidates", raw) if isinstance(raw, dict) else raw
    verified = verify_all(cand_list, Path(args.repo), intel)
    text = json.dumps({"findings": verified}, indent=2)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    else:
        print(text)


if __name__ == "__main__":
    main()
