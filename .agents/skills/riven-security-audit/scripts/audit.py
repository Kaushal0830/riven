#!/usr/bin/env python3
"""RIVEN Security Audit Skill — Unified Zero-Dependency CLI Entrypoint.

Usage examples:
  python3 audit.py .
  python3 audit.py /path/to/repo --scope src/auth --format markdown
  python3 audit.py /path/to/repo --base main --head HEAD --format sarif --output riven.sarif
  python3 audit.py /path/to/repo --candidates ai_candidates.json --baseline prev.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

# Ensure sibling script imports work regardless of CWD
sys.path.insert(0, str(Path(__file__).resolve().parent))

from attack_graph import build_attack_graph, build_coverage_ledger
from recon import RepoSafetyError, run_recon
from report import compute_regression_diff, render_markdown, render_sarif
from scan import SEVERITY_RANK, normalize_and_deduplicate, run_deterministic_scan
from verify import verify_all


def run_full_pipeline(
    repo_root: Path,
    *,
    scope_paths: list[str] | None = None,
    base_ref: str | None = None,
    head_ref: str = "HEAD",
    allow_network_osv: bool = True,
    enable_semgrep: bool = True,
    include_tests: bool = False,
    extra_candidates: list[dict[str, Any]] | None = None,
    baseline_data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    intel = run_recon(repo_root, scope_paths=scope_paths, base_ref=base_ref, head_ref=head_ref)
    scan_out = run_deterministic_scan(
        repo_root,
        intel,
        allow_network_osv=allow_network_osv,
        enable_semgrep=enable_semgrep,
        include_tests=include_tests,
    )

    combined = list(scan_out["candidates"])
    if extra_candidates:
        combined = normalize_and_deduplicate(combined + list(extra_candidates))

    verified = verify_all(combined, repo_root, intel)
    graph = build_attack_graph(intel, verified)
    coverage = build_coverage_ledger(
        intel,
        verified,
        scan_out["analyzer_statuses"],
        suppressed=scan_out.get("suppressed", []),
        include_tests=include_tests,
    )
    regression = compute_regression_diff(verified, baseline_data) if baseline_data else None

    return {
        "recon": intel,
        "findings": verified,
        "attack_graph": graph,
        "coverage": coverage,
        "limitations": scan_out["limitations"],
        "regression": regression,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="RIVEN Security Audit Skill: deterministic recon, AST/taint scan, OSV, verification, attack graph, and SARIF/Markdown reporting."
    )
    parser.add_argument("repo", nargs="?", default=".", help="Path to repository to audit (default: current directory)")
    parser.add_argument("--scope", action="append", default=[], help="Restrict audit to specific directory or file path(s)")
    parser.add_argument("--base", default=None, help="Git base branch/commit for incremental diff review")
    parser.add_argument("--head", default="HEAD", help="Git head branch/commit for incremental diff review")
    parser.add_argument("--no-network", action="store_true", help="Disable live OSV.dev network lookups")
    parser.add_argument("--no-semgrep", action="store_true", help="Skip Semgrep even if installed")
    parser.add_argument("--include-tests", action="store_true", help="Include test directories/files in scanning")
    parser.add_argument("--fail-on", choices=["critical", "high", "medium", "low"], default=None, help="Exit with code 3 if any CONFIRMED vulnerability meets or exceeds this severity (for CI gating)")
    parser.add_argument("--candidates", default=None, help="Optional JSON file of AI-agent candidate findings to independently verify and merge")
    parser.add_argument("--baseline", default=None, help="Optional previous JSON audit file for regression comparison (new/fixed/reintroduced)")
    parser.add_argument("--format", choices=["markdown", "json", "sarif"], default="markdown", help="Output format")
    parser.add_argument("--output", default=None, help="Write report output to a file path")
    parser.add_argument("--save-baseline", default=None, help="Save full JSON audit bundle to this path for future regression comparisons")
    args = parser.parse_args()

    extra: list[dict[str, Any]] | None = None
    if args.candidates:
        raw_c = json.loads(Path(args.candidates).read_text(encoding="utf-8"))
        extra = raw_c.get("candidates", raw_c) if isinstance(raw_c, dict) else raw_c

    baseline: dict[str, Any] | None = None
    if args.baseline and Path(args.baseline).exists():
        baseline = json.loads(Path(args.baseline).read_text(encoding="utf-8"))

    try:
        bundle = run_full_pipeline(
            Path(args.repo),
            scope_paths=args.scope,
            base_ref=args.base,
            head_ref=args.head,
            allow_network_osv=not args.no_network,
            enable_semgrep=not args.no_semgrep,
            include_tests=args.include_tests,
            extra_candidates=extra,
            baseline_data=baseline,
        )
    except RepoSafetyError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(2)

    if args.save_baseline:
        out_p = Path(args.save_baseline)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(bundle, indent=2), encoding="utf-8")

    if args.format == "json":
        rendered = json.dumps(bundle, indent=2)
    elif args.format == "sarif":
        rendered = render_sarif(bundle)
    else:
        rendered = render_markdown(bundle)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    else:
        print(rendered)

    if args.fail_on:
        threshold = SEVERITY_RANK[args.fail_on]
        tripped = [
            f
            for f in bundle["findings"]
            if f.get("verification_status") == "confirmed"
            and SEVERITY_RANK.get(str(f.get("severity", "info")), 0) >= threshold
        ]
        if tripped:
            sys.exit(3)


if __name__ == "__main__":
    main()
