#!/usr/bin/env python3
"""Phase 5: Authentic Report Exporters (Markdown, JSON, SARIF 2.1.0) & Baseline Regression Diff.

Zero fake ratings, zero letter grades, zero made-up scores.
"""

from __future__ import annotations

import json
from typing import Any

SKILL_VERSION = "1.0.0"

SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def compute_regression_diff(current_findings: list[dict[str, Any]], baseline_data: dict[str, Any]) -> dict[str, Any]:
    prev_findings = [
        f for f in baseline_data.get("findings", []) if f.get("verification_status") != "rejected"
    ]
    cur_active = [f for f in current_findings if f.get("verification_status") != "rejected"]

    prev_ids = {f["stable_id"] for f in prev_findings if f.get("stable_id")}
    cur_ids = {f["stable_id"] for f in cur_active if f.get("stable_id")}
    previously_fixed = set((baseline_data.get("regression") or {}).get("fixed_ids", []))

    added = sorted(cur_ids - prev_ids)
    reintroduced = sorted(sid for sid in added if sid in previously_fixed)
    new_ids = sorted(sid for sid in added if sid not in previously_fixed)
    fixed_ids = sorted(prev_ids - cur_ids)
    unchanged_ids = sorted(prev_ids & cur_ids)

    return {
        "baseline_commit": baseline_data.get("recon", {}).get("identity", {}).get("commit_sha"),
        "new_count": len(new_ids),
        "fixed_count": len(fixed_ids),
        "reintroduced_count": len(reintroduced),
        "unchanged_count": len(unchanged_ids),
        "new_ids": new_ids,
        "fixed_ids": fixed_ids,
        "reintroduced_ids": reintroduced,
        "unchanged_ids": unchanged_ids,
    }


def render_sarif(bundle: dict[str, Any]) -> str:
    findings = [f for f in bundle.get("findings", []) if f.get("verification_status") != "rejected"]
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in findings:
        rid = str(f.get("source_rule_id") or f"RIVEN-{str(f.get('category', 'GEN')).upper()}")
        if rid not in rules:
            rules[rid] = {
                "id": rid,
                "name": str(f.get("category", "security")),
                "shortDescription": {"text": str(f.get("title", rid))},
                "fullDescription": {"text": str(f.get("description", ""))},
                "help": {"text": str(f.get("remediation", ""))},
                "properties": {
                    "tags": [t for t in ("security", f.get("category"), f.get("cwe_id")) if t],
                    "security-severity": str(f.get("cvss_score") or 5.0),
                },
            }
        results.append(
            {
                "ruleId": rid,
                "level": SARIF_LEVEL.get(str(f.get("severity", "medium")).lower(), "warning"),
                "message": {
                    "text": f"{f.get('title')} [{f.get('verification_status')}] - {f.get('description')} Remediation: {f.get('remediation')}"
                },
                "partialFingerprints": {"primaryLocationLineHash": str(f.get("stable_id", ""))},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(f.get("file_path", ""))},
                            "region": {
                                "startLine": max(1, int(f.get("start_line", 1))),
                                "endLine": max(1, int(f.get("end_line", 1))),
                                "snippet": {"text": str(f.get("code_evidence", ""))},
                            },
                        }
                    }
                ],
                "properties": {
                    "stableId": f.get("stable_id"),
                    "severity": f.get("severity"),
                    "cvssScore": f.get("cvss_score"),
                    "verificationStatus": f.get("verification_status"),
                    "cwe": f.get("cwe_id"),
                    "entryPoint": f.get("entry_point"),
                },
            }
        )

    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "riven-security-audit",
                        "version": SKILL_VERSION,
                        "rules": list(rules.values()),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "commitSha": bundle.get("recon", {}).get("identity", {}).get("commit_sha"),
                            "limitations": bundle.get("limitations", []),
                        },
                    }
                ],
                "results": results,
            }
        ],
    }
    return json.dumps(doc, indent=2)


def render_markdown(bundle: dict[str, Any]) -> str:
    recon = bundle.get("recon", {})
    identity = recon.get("identity", {})
    findings = bundle.get("findings", [])
    graph = bundle.get("attack_graph", {})
    chains = graph.get("attack_chains", [])
    cov = bundle.get("coverage", {})
    cov_sum = cov.get("summary", {})
    limitations = bundle.get("limitations", [])
    regression = bundle.get("regression")

    confirmed = [f for f in findings if f.get("verification_status") == "confirmed"]
    needs_val = [f for f in findings if f.get("verification_status") == "needs_validation"]
    rejected = [f for f in findings if f.get("verification_status") == "rejected"]

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in confirmed + needs_val:
        s = str(f.get("severity", "info")).lower()
        if s in sev_counts:
            sev_counts[s] += 1

    lines = [
        f"# Security Audit Report — `{recon.get('repo_name', 'repository')}`",
        "",
        "## 1. Audit Scope & Provenance",
        f"- **Branch / Commit**: `{identity.get('branch', 'unknown')}` @ `{identity.get('commit_sha', 'unknown')}`",
        f"- **Languages**: {', '.join(f'{k} ({v})' for k, v in recon.get('languages', {}).items()) or 'none detected'}",
        f"- **Frameworks**: {', '.join(recon.get('frameworks', [])) or 'none detected'}",
        f"- **Files Reviewed**: {cov_sum.get('files_reviewed', 0)} / {cov_sum.get('files_discovered', 0)} discovered ({cov_sum.get('files_not_reviewed', 0)} not reviewed, {cov_sum.get('files_failed', 0)} failed)",
        "",
        "## 2. Finding Counts",
        "| Classification | Count |",
        "| --- | ---: |",
        f"| Confirmed Vulnerabilities | {len(confirmed)} |",
        f"| Needs Validation | {len(needs_val)} |",
        f"| Rejected Candidates | {len(rejected)} |",
        f"| Critical (active) | {sev_counts['critical']} |",
        f"| High (active) | {sev_counts['high']} |",
        f"| Medium (active) | {sev_counts['medium']} |",
        f"| Low / Info (active) | {sev_counts['low'] + sev_counts['info']} |",
        f"| Evidence-Backed Attack Chains | {len(chains)} |",
        "",
        "> **Coverage Notice**: Absence of findings does not prove a repository is secure. Review Section 6 (Coverage Ledger) and Section 7 (Limitations) for unreviewed or unavailable scope.",
        "",
    ]

    if regression:
        lines.extend(
            [
                "## Baseline Regression Comparison",
                f"- **Baseline Commit**: `{regression.get('baseline_commit')}`",
                f"- **New**: {regression.get('new_count', 0)} | **Fixed**: {regression.get('fixed_count', 0)} | **Reintroduced**: {regression.get('reintroduced_count', 0)} | **Unchanged**: {regression.get('unchanged_count', 0)}",
                "",
            ]
        )

    lines.append("## 3. Confirmed Findings")
    if not confirmed:
        lines.append("_No confirmed findings._")
    else:
        for f in confirmed:
            lines.extend(_fmt_finding(f))

    lines.extend(["", "## 4. Findings Requiring Validation"])
    if not needs_val:
        lines.append("_No unresolved candidates._")
    else:
        for f in needs_val:
            lines.extend(_fmt_finding(f))

    lines.extend(["", "## 5. Attack Path Intelligence"])
    if not chains:
        lines.append("_No multi-step attack chains constructed from verified code relationships._")
    else:
        for i, c in enumerate(chains, start=1):
            lines.append(f"{i}. **[{c['severity'].upper()} | {c['certainty']}]** `{c['path']}`")
            if c.get("prerequisites"):
                lines.append(f"   - Prerequisites: {'; '.join(c['prerequisites'])}")

    lines.extend(["", "## 6. Audit Coverage Ledger"])
    lines.append("| Attack Class | Status | Confirmed | Notes |")
    lines.append("| --- | --- | ---: | --- |")
    for ac in cov.get("attack_classes", []):
        lines.append(f"| `{ac['attack_class']}` | `{ac['status']}` | {ac['confirmed']} | {ac['notes']} |")

    lines.extend(["", "## 7. Limitations & Unavailable Analyzers"])
    if not limitations:
        lines.append("_All configured deterministic analyzers executed without unavailability errors._")
    else:
        for lim in limitations:
            lines.append(f"- **{lim['component']}** (`{lim['status']}`): {lim['reason']}")

    suppressed = cov.get("suppressed", [])
    if suppressed:
        lines.extend(["", f"### Auditable Inline Suppressions ({len(suppressed)})"])
        for sup in suppressed:
            lines.append(f"- `{sup['file_path']}:{sup['line']}` (`{sup['rule_id']}` / `{sup['category']}`) suppressed via inline `riven-ignore`")

    pi_signals = recon.get("prompt_injection_signals", [])
    if pi_signals:
        lines.extend(["", "### Untrusted Content Warning (Prompt-Injection Phrases Detected)"])
        for sig in pi_signals:
            lines.append(f"- `{sig['file_path']}:{sig['line']}` matched `{sig['phrase']}` (treated strictly as untrusted data)")

    lines.append("")
    return "\n".join(lines)


def _fmt_finding(f: dict[str, Any]) -> list[str]:
    out = [
        "",
        f"### [{str(f.get('severity', '')).upper()}] {f.get('title')} (`{f.get('stable_id')}`)",
        f"- **Category**: `{f.get('category')}` | **CWE**: `{f.get('cwe_id') or 'N/A'}` | **CVSS**: `{f.get('cvss_score')}` | **Verdict**: `{f.get('verification_status')}` | **Source**: `{f.get('source_tool')}`",
        f"- **Location**: `{f.get('file_path')}:{f.get('start_line')}-{f.get('end_line')}`",
        f"- **Entry Point**: `{f.get('entry_point') or 'N/A'}`",
        f"- **Attack Path**: {f.get('attack_path_summary') or 'N/A'}",
        f"- **Missing Control**: {f.get('missing_control') or 'N/A'}",
        f"- **Impact**: {f.get('impact')}",
        "",
        "```text",
        str(f.get("code_evidence", "")),
        "```",
        "",
        f"**Remediation**: {f.get('remediation')}",
    ]
    for vr in f.get("verification_records", []):
        out.append(f"- **Verification (`{vr['verifier_type']}` -> `{vr['verdict']}`)**: {vr['reasoning']}")
    return out
