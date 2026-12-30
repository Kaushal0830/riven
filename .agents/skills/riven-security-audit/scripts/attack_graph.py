#!/usr/bin/env python3
"""Phase 4: Evidence-Backed Attack Path Graph & Audit Coverage Ledger (zero dependencies).

Constructs a directed graph strictly from verified repository components, routes,
imports, and non-rejected findings. Distinguishes `confirmed` from `inferred`
edges and never invents relationships unsupported by source code.
"""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any

from scan import SEVERITY_RANK

IMPACT_BY_CATEGORY: dict[str, tuple[str, str]] = {
    "sql_injection": ("database", "Unauthorized Database Read/Write"),
    "command_injection": ("sensitive_op", "Arbitrary OS Command Execution"),
    "code_injection": ("sensitive_op", "Remote Code Execution"),
    "template_injection": ("sensitive_op", "Server-Side Template Code Execution"),
    "unsafe_deserialization": ("sensitive_op", "Arbitrary Object / Code Execution"),
    "path_traversal": ("sensitive_op", "Unauthorized Filesystem Access"),
    "ssrf": ("external_service", "Internal Network / Metadata Access"),
    "auth_bypass": ("trust_boundary", "Authentication Bypass & Privilege Escalation"),
    "missing_auth": ("trust_boundary", "Unauthenticated Sensitive Operation"),
    "idor": ("database", "Cross-User Unauthorized Data Access"),
    "mass_assignment": ("database", "Unauthorized Privilege / State Mutation"),
    "hardcoded_secret": ("trust_boundary", "Credential / Secret Compromise"),
    "prompt_injection": ("external_service", "LLM Instruction Override / Unsafe Tool Execution"),
    "vulnerable_dependency": ("dependency", "Known Vulnerable Supply-Chain Component"),
    "data_exposure": ("sensitive_op", "Sensitive Credential / PII Disclosure"),
    "xss": ("sensitive_op", "Cross-Site Scripting / Browser Session Compromise"),
    "open_redirect": ("external_service", "Unvalidated Redirect / Phishing"),
    "zip_slip": ("sensitive_op", "Arbitrary Filesystem Overwrite via Archive Extraction"),
    "weak_crypto": ("trust_boundary", "Weak Cryptographic Protection"),
    "ci_script_injection": ("trust_boundary", "CI/CD Runner Compromise & Secret Exfiltration"),
    "container_misconfig": ("sensitive_op", "Container Supply-Chain / Privilege Risk"),
}

ALL_ATTACK_CLASSES = [
    ("injection", "Injection (SQL, Command, Code, SSTI, Deserialization, Path Traversal, Zip-Slip)"),
    ("authentication", "Authentication, Authorization & IDOR"),
    ("data_security", "Data Exposure, Hardcoded Secrets, Weak Crypto & Unsafe Logging"),
    ("api_security", "API Security, Mass Assignment, SSRF, XSS, Open Redirect & CORS"),
    ("dependency", "Third-Party Dependencies & Supply Chain"),
    ("ai_llm", "AI / LLM Prompt Injection & Unsafe Output/Tool Execution"),
    ("ci_infra", "CI/CD Workflows & Container Configuration"),
]

CATEGORY_TO_CLASS = {
    "sql_injection": "injection",
    "command_injection": "injection",
    "code_injection": "injection",
    "template_injection": "injection",
    "unsafe_deserialization": "injection",
    "path_traversal": "injection",
    "zip_slip": "injection",
    "xxe": "injection",
    "auth_bypass": "authentication",
    "missing_auth": "authentication",
    "idor": "authentication",
    "data_exposure": "data_security",
    "hardcoded_secret": "data_security",
    "weak_crypto": "data_security",
    "insecure_tls": "data_security",
    "debug_enabled": "data_security",
    "mass_assignment": "api_security",
    "ssrf": "api_security",
    "xss": "api_security",
    "open_redirect": "api_security",
    "insecure_cors": "api_security",
    "vulnerable_dependency": "dependency",
    "prompt_injection": "ai_llm",
    "ci_script_injection": "ci_infra",
    "container_misconfig": "ci_infra",
}


def _find_simple_paths(
    adj: dict[str, list[tuple[str, dict[str, Any]]]],
    start: str,
    target: str,
    max_depth: int = 6,
) -> list[list[str]]:
    paths: list[list[str]] = []

    def dfs(node: str, visited: list[str]) -> None:
        if len(paths) >= 20:
            return
        if node == target:
            paths.append(list(visited))
            return
        if len(visited) >= max_depth:
            return
        for nxt, _edge in adj.get(node, []):
            if nxt not in visited:
                visited.append(nxt)
                dfs(nxt, visited)
                visited.pop()

    dfs(start, [start])
    return paths


def build_attack_graph(intel: dict[str, Any], findings: list[dict[str, Any]]) -> dict[str, Any]:
    nodes: dict[str, dict[str, Any]] = {}
    edges_map: dict[tuple[str, str, str], dict[str, Any]] = {}

    def add_node(key: str, ntype: str, label: str, **extra: Any) -> None:
        if key not in nodes:
            nodes[key] = {"id": key, "type": ntype, "label": label, **extra}

    def add_edge(src: str, dst: str, etype: str, certainty: str, evidence: str, prerequisite: str | None = None) -> None:
        k = (src, dst, etype)
        if k not in edges_map and src in nodes and dst in nodes:
            edges_map[k] = {
                "source": src,
                "target": dst,
                "type": etype,
                "certainty": certainty,
                "evidence": evidence,
                "prerequisite": prerequisite,
            }

    active = [f for f in findings if f.get("verification_status") != "rejected"]
    routes = intel.get("routes", [])
    relevant_files = {f["file_path"] for f in active} | {r["file_path"] for r in routes}

    for fp in sorted(relevant_files):
        add_node(f"component:{fp}", "component", fp, file_path=fp)

    for r in routes:
        rkey = f"route:{r['method']}:{r['path']}:{r['file_path']}:{r['line_number']}"
        add_node(
            rkey,
            "route",
            f"{r['method']} {r['path']}",
            file_path=r["file_path"],
            line_number=r["line_number"],
            has_auth_hint=r["has_auth_hint"],
        )
        add_edge(
            rkey,
            f"component:{r['file_path']}",
            "calls",
            "confirmed",
            f"Route handler `{r['handler']}` defined at {r['file_path']}:{r['line_number']}",
            "Unauthenticated HTTP request" if not r["has_auth_hint"] else f"Auth: {', '.join(r.get('auth_mechanisms', []))}",
        )

    # Confirmed inter-file import edges
    stem_to_files: dict[str, list[str]] = defaultdict(list)
    for fp in relevant_files:
        stem_to_files[Path(fp).stem.lower()].append(fp)
    import_graph = intel.get("import_graph", {})
    for src in sorted(relevant_files):
        for imp in import_graph.get(src, []):
            stem = imp.split(".")[-1].split("/")[-1].lower()
            for tgt in stem_to_files.get(stem, []):
                if tgt != src:
                    add_edge(f"component:{src}", f"component:{tgt}", "depends_on", "confirmed", f"`{src}` imports `{imp}`")

    # Connect vulnerabilities strictly to their verified route/component and concrete impact
    for f in active:
        sid = str(f["stable_id"])
        cat = str(f["category"])
        sev = str(f["severity"])
        fp = str(f["file_path"])
        ln = int(f["start_line"])
        vstat = str(f["verification_status"])
        vkey = f"vuln:{sid}"
        add_node(vkey, "vulnerability", f"[{sev.upper()}] {f['title'][:72]}", file_path=fp, line_number=ln, severity=sev, stable_id=sid)

        ep_str = str(f.get("entry_point") or "")
        file_routes = [r for r in routes if r["file_path"] == fp]
        matched_route = None
        for r in file_routes:
            if ep_str and (f"{r['method']} {r['path']}" in ep_str or f"({r['handler']})" in ep_str):
                matched_route = r
                break

        if matched_route:
            rkey = f"route:{matched_route['method']}:{matched_route['path']}:{matched_route['file_path']}:{matched_route['line_number']}"
            add_edge(
                rkey,
                vkey,
                "missing_control" if cat in {"missing_auth", "idor", "auth_bypass"} else "data_flow",
                "confirmed" if vstat == "confirmed" else "inferred",
                f"Endpoint `{matched_route['method']} {matched_route['path']}` reaches `{fp}:{ln}`",
                f.get("exploitation_conditions"),
            )
        else:
            add_node(f"component:{fp}", "component", fp, file_path=fp)
            add_edge(
                f"component:{fp}",
                vkey,
                "exploits",
                "confirmed" if vstat == "confirmed" else "inferred",
                f"Weakness located at `{fp}:{ln}`",
                f.get("exploitation_conditions"),
            )

        imp_type, imp_label = IMPACT_BY_CATEGORY.get(cat, ("sensitive_op", f"Security Impact ({cat})"))
        ikey = f"impact:{cat}"
        add_node(ikey, imp_type, imp_label, severity=sev)
        add_edge(
            vkey,
            ikey,
            "impacts",
            "confirmed" if vstat == "confirmed" else "inferred",
            str(f.get("impact") or imp_label),
            f.get("missing_control"),
        )

    # Extract multi-step attack chains
    adj: dict[str, list[tuple[str, dict[str, Any]]]] = defaultdict(list)
    edge_lookup: dict[tuple[str, str], dict[str, Any]] = {}
    in_deg: dict[str, int] = defaultdict(int)
    for e in edges_map.values():
        adj[e["source"]].append((e["target"], e))
        edge_lookup[(e["source"], e["target"])] = e
        in_deg[e["target"]] += 1

    entries = [k for k, n in nodes.items() if n["type"] == "route"]
    if not entries:
        entries = [k for k, n in nodes.items() if n["type"] == "component" and in_deg[k] == 0]
    impacts = [k for k in nodes if k.startswith("impact:")]

    chains: list[dict[str, Any]] = []
    seen: set[tuple[str, ...]] = set()
    for ent in entries:
        for imp in impacts:
            for path in _find_simple_paths(adj, ent, imp, max_depth=6):
                vulns = [n for n in path if n.startswith("vuln:")]
                if not vulns:
                    continue
                sig = tuple(path)
                if sig in seen:
                    continue
                seen.add(sig)
                pairs = list(zip(path[:-1], path[1:]))
                certs = [edge_lookup[p]["certainty"] for p in pairs]
                prereqs = list(dict.fromkeys(edge_lookup[p]["prerequisite"] for p in pairs if edge_lookup[p].get("prerequisite")))
                top_sev = max((nodes[v].get("severity", "medium") for v in vulns), key=lambda s: SEVERITY_RANK.get(s, 0))
                chains.append(
                    {
                        "title": f"{nodes[ent]['label']} -> {nodes[imp]['label']}",
                        "severity": top_sev,
                        "certainty": "confirmed" if all(c == "confirmed" for c in certs) else "inferred",
                        "finding_ids": [v.split(":", 1)[1] for v in vulns],
                        "prerequisites": prereqs,
                        "path": " -> ".join(nodes[n]["label"] for n in path),
                    }
                )

    chains.sort(key=lambda c: (-SEVERITY_RANK.get(c["severity"], 0), 0 if c["certainty"] == "confirmed" else 1))
    return {
        "nodes": list(nodes.values()),
        "edges": list(edges_map.values()),
        "attack_chains": chains[:40],
    }


def build_coverage_ledger(
    intel: dict[str, Any],
    findings: list[dict[str, Any]],
    analyzer_statuses: dict[str, dict[str, Any]],
    *,
    suppressed: list[dict[str, Any]] | None = None,
    include_tests: bool = False,
) -> dict[str, Any]:
    by_file: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for f in findings:
        by_file[str(f["file_path"])].append(f)

    file_entries: list[dict[str, Any]] = []
    for idx in intel.get("indexed_files", []):
        rel = idx["rel_path"]
        flist = by_file.get(rel, [])
        conf = sum(1 for f in flist if f.get("verification_status") == "confirmed")
        unres = sum(1 for f in flist if f.get("verification_status") == "needs_validation")
        if idx.get("is_test") and not include_tests:
            file_entries.append({"file": rel, "status": "skipped_out_of_scope", "confirmed": 0, "total": 0, "notes": "skipped_test_file (pass --include-tests to audit)"})
            continue
        if idx["parser"] == "text_only" and idx["language"] not in {"yaml", "json", "toml", "dockerfile", "other"}:
            status = "reviewed_confirmed_findings" if conf else ("reviewed_unresolved_candidates" if unres else "not_reviewed")
            note = f"No AST analyzer for `{idx['language']}`; config/secret hygiene only."
        elif conf:
            status = "reviewed_confirmed_findings"
            note = f"{idx['parser']}: {conf} confirmed finding(s)."
        elif unres:
            status = "reviewed_unresolved_candidates"
            note = f"{idx['parser']}: {unres} candidate(s) requiring validation."
        else:
            status = "reviewed_no_findings"
            note = f"{idx['parser']}: no findings identified."
        file_entries.append({"file": rel, "status": status, "confirmed": conf, "total": len(flist), "notes": note})

    for sk in intel.get("skipped_files", []):
        reason = sk["reason"]
        st = "skipped_out_of_scope" if reason == "skipped_out_of_scope" else ("analysis_failed" if reason.startswith("read_error:") else "not_reviewed")
        file_entries.append({"file": sk["rel_path"], "status": st, "confirmed": 0, "total": 0, "notes": reason})

    planned_classes = {u["attack_class"] for u in intel.get("review_units", [])}
    attack_class_entries: list[dict[str, Any]] = []
    for cls_key, cls_label in ALL_ATTACK_CLASSES:
        c_list = [f for f in findings if CATEGORY_TO_CLASS.get(str(f.get("category", ""))) == cls_key]
        conf = sum(1 for f in c_list if f.get("verification_status") == "confirmed")
        unres = sum(1 for f in c_list if f.get("verification_status") == "needs_validation")
        if cls_key == "dependency" and analyzer_statuses.get("osv_dependency_advisories", {}).get("status") in {"skipped_unavailable", "analysis_failed"}:
            st = analyzer_statuses["osv_dependency_advisories"]["status"]
            note = analyzer_statuses["osv_dependency_advisories"]["notes"]
        elif conf:
            st = "reviewed_confirmed_findings"
            note = f"{cls_label}: {conf} confirmed."
        elif unres:
            st = "reviewed_unresolved_candidates"
            note = f"{cls_label}: {unres} needs validation."
        elif cls_key in planned_classes:
            st = "reviewed_no_findings"
            note = f"{cls_label}: investigated; no findings identified."
        else:
            st = "not_reviewed"
            note = f"{cls_label}: no matching attack surface discovered in repository."
        attack_class_entries.append({"attack_class": cls_key, "status": st, "confirmed": conf, "notes": note})

    reviewed_cnt = sum(1 for e in file_entries if e["status"] in {"reviewed_no_findings", "reviewed_confirmed_findings", "reviewed_unresolved_candidates"})
    return {
        "summary": {
            "files_discovered": len(file_entries),
            "files_reviewed": reviewed_cnt,
            "files_with_confirmed_findings": sum(1 for e in file_entries if e["status"] == "reviewed_confirmed_findings"),
            "files_with_unresolved_candidates": sum(1 for e in file_entries if e["status"] == "reviewed_unresolved_candidates"),
            "files_not_reviewed": sum(1 for e in file_entries if e["status"] in {"not_reviewed", "skipped_out_of_scope"}),
            "files_failed": sum(1 for e in file_entries if e["status"] == "analysis_failed"),
            "inline_suppressed": len(suppressed or []),
        },
        "analyzers": analyzer_statuses,
        "attack_classes": attack_class_entries,
        "files": file_entries,
        "suppressed": suppressed or [],
    }
