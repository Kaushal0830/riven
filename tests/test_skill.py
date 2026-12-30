"""Automated test suite for the riven-security-audit AI skill (pure stdlib unittest)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / ".agents" / "skills" / "riven-security-audit" / "scripts"
SKILL_MD = REPO_ROOT / ".agents" / "skills" / "riven-security-audit" / "SKILL.md"
VULN_APP = REPO_ROOT / "fixtures" / "vuln_app"

sys.path.insert(0, str(SCRIPTS_DIR))

from audit import run_full_pipeline  # noqa: E402
from recon import RepoSafetyError, run_recon, safe_resolve_under_root, validate_git_ref  # noqa: E402
from report import compute_regression_diff, render_markdown, render_sarif  # noqa: E402
from verify import verify_candidate  # noqa: E402

EXPECTED_TRUE_POSITIVES: set[tuple[str, str]] = {
    # Python
    ("src/api/users.py", "sql_injection"),
    ("src/api/users.py", "idor"),
    ("src/api/users.py", "mass_assignment"),
    ("src/api/users.py", "data_exposure"),
    ("src/api/files_and_tools.py", "hardcoded_secret"),
    ("src/api/files_and_tools.py", "command_injection"),
    ("src/api/files_and_tools.py", "path_traversal"),
    ("src/api/files_and_tools.py", "unsafe_deserialization"),
    ("src/api/files_and_tools.py", "ssrf"),
    ("src/api/files_and_tools.py", "auth_bypass"),
    ("src/ai/assistant.py", "prompt_injection"),
    ("src/ai/assistant.py", "code_injection"),
    ("src/prompt_injection_trap.py", "code_injection"),
    # TypeScript / React
    ("src/web/server.ts", "sql_injection"),
    ("src/web/server.ts", "command_injection"),
    ("src/web/server.ts", "mass_assignment"),
    ("src/web/ProfileView.tsx", "xss"),
    ("src/web/ProfileView.tsx", "open_redirect"),
    # Go
    ("src/go_service/server.go", "sql_injection"),
    ("src/go_service/server.go", "command_injection"),
    ("src/go_service/server.go", "insecure_tls"),
    ("src/go_service/server.go", "xss"),
    # CI/CD & Docker
    (".github/workflows/pr-check.yml", "ci_script_injection"),
    ("Dockerfile", "container_misconfig"),
}

SAFE_CONTROLS = {
    "get_user_safe",
    "list_uploads_safe",
    "load_yaml_safe",
    "read_file_safe",
    "safeGoControls",
}


class TestRivenSecurityAuditSkill(unittest.TestCase):
    def test_skill_frontmatter_portability_and_files_exist(self) -> None:
        text = SKILL_MD.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("---\n"))
        self.assertIn("name: riven-security-audit", text)
        self.assertIn("description:", text)
        # Ensure SKILL.md is path-independent (no hardcoded .agents/skills/ path in commands)
        self.assertNotIn("python3 .agents/skills/", text)
        self.assertIn("<SKILL_DIR>/scripts/audit.py", text)
        for ref in ("attack-classes.md", "adversarial-verification.md", "prompt-injection-defense.md"):
            self.assertTrue((SKILL_MD.parent / "references" / ref).exists())

    def test_dynamic_review_units_omit_irrelevant_surfaces(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "math_util.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
            intel = run_recon(p)
            classes = {u["attack_class"] for u in intel["review_units"]}
            self.assertNotIn("ai_llm", classes)
            self.assertNotIn("api_security", classes)
            self.assertNotIn("dependency", classes)
            self.assertNotIn("ci_infra", classes)

    def test_multi_language_benchmark_precision_recall_and_zero_safe_fps(self) -> None:
        t0 = time.perf_counter()
        bundle = run_full_pipeline(VULN_APP, allow_network_osv=False, enable_semgrep=False)
        elapsed = time.perf_counter() - t0

        confirmed = [f for f in bundle["findings"] if f["verification_status"] == "confirmed"]
        code_confirmed = [f for f in confirmed if f["category"] != "vulnerable_dependency"]
        detected_pairs = {(f["file_path"], f["category"]) for f in code_confirmed}

        tp = detected_pairs & EXPECTED_TRUE_POSITIVES
        fn = EXPECTED_TRUE_POSITIVES - detected_pairs
        safe_fps = [
            f
            for f in code_confirmed
            if f.get("metadata", {}).get("function") in SAFE_CONTROLS
            or any(fn_name in str(f.get("entry_point") or "") for fn_name in SAFE_CONTROLS)
            or "safeGoControls" in f.get("code_evidence", "")
        ]

        recall = len(tp) / len(EXPECTED_TRUE_POSITIVES)
        precision = len(tp) / max(1, len(code_confirmed))
        print(
            f"\n[MULTI-LANG BENCHMARK] duration={elapsed:.3f}s | code_confirmed={len(code_confirmed)} | "
            f"TP={len(tp)}/{len(EXPECTED_TRUE_POSITIVES)} | recall={recall:.2%} | "
            f"precision={precision:.2%} | safe_FP={len(safe_fps)}"
        )

        self.assertEqual(len(safe_fps), 0, f"False positives on safe controls: {safe_fps}")
        self.assertEqual(recall, 1.0, f"Missed true positives: {sorted(fn)}")
        self.assertGreaterEqual(precision, 0.70, f"Low precision: {precision:.2%}")

        # Verify languages detected include python, typescript, tsx, go, yaml, dockerfile
        langs = bundle["recon"]["languages"]
        for expected_lang in ("python", "typescript", "tsx", "go", "yaml", "dockerfile"):
            self.assertIn(expected_lang, langs)

        # Verify attack chains, prompt injection detection, secret redaction, SARIF 2.1.0
        chains = bundle["attack_graph"]["attack_chains"]
        self.assertGreaterEqual(len(chains), 8)
        self.assertGreaterEqual(len(bundle["recon"]["prompt_injection_signals"]), 2)
        secret_f = next(f for f in confirmed if f["category"] == "hardcoded_secret")
        self.assertNotIn("prod_super_secret_signing_key_9876543210", secret_f["code_evidence"])
        self.assertIn("[REDACTED_SECRET]", secret_f["code_evidence"])

        sarif = json.loads(render_sarif(bundle))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 24)
        md = render_markdown(bundle)
        self.assertIn("## 6. Audit Coverage Ledger", md)

    def test_inline_suppression_rivenignore_and_test_file_skipping(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".rivenignore").write_text("generated/*\n", encoding="utf-8")
            (root / "generated").mkdir()
            (root / "generated" / "auto.py").write_text("def f(x):\n    return eval(x)\n", encoding="utf-8")
            (root / "tests").mkdir()
            (root / "tests" / "test_demo.py").write_text(
                "SECRET_KEY = 'dummy_secret_value_for_unit_tests_12345'\n", encoding="utf-8"
            )
            (root / "app.py").write_text(
                "def calc(x):\n    return eval(x)  # riven-ignore: RIVEN-AST-CODEI-001\n",
                encoding="utf-8",
            )

            bundle = run_full_pipeline(root, allow_network_osv=False, enable_semgrep=False)
            self.assertEqual(len(bundle["findings"]), 0)
            self.assertEqual(bundle["coverage"]["summary"]["inline_suppressed"], 1)
            md = render_markdown(bundle)
            self.assertIn("Auditable Inline Suppressions (1)", md)
            skipped_reasons = {f["file"]: f["notes"] for f in bundle["coverage"]["files"]}
            self.assertEqual(skipped_reasons["generated/auto.py"], "skipped_by_rivenignore")
            self.assertIn("skipped_test_file", skipped_reasons["tests/test_demo.py"])

    def test_verifier_rejects_hallucinations_and_safe_controls(self) -> None:
        intel = run_recon(VULN_APP)
        base = {
            "category": "sql_injection",
            "title": "Candidate",
            "description": "Test",
            "file_path": "src/does_not_exist.py",
            "start_line": 5,
            "end_line": 5,
            "impact": "Impact",
            "severity": "high",
            "confidence": 0.9,
            "remediation": "Fix",
            "source_tool": "agent:injection",
        }
        self.assertEqual(verify_candidate(base, VULN_APP, intel)["verification_status"], "rejected")
        self.assertEqual(
            verify_candidate({**base, "file_path": "src/api/users.py", "start_line": 9999, "end_line": 9999}, VULN_APP, intel)["verification_status"],
            "rejected",
        )
        self.assertEqual(
            verify_candidate({**base, "file_path": "src/api/users.py", "start_line": 53, "end_line": 53}, VULN_APP, intel)["verification_status"],
            "rejected",
        )
        self.assertEqual(
            verify_candidate({**base, "file_path": "src/api/users.py", "start_line": 25, "end_line": 25}, VULN_APP, intel)["verification_status"],
            "needs_validation",
        )

    def test_path_traversal_and_unsafe_git_ref_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "ok.py").write_text("x = 1\n", encoding="utf-8")
            self.assertEqual(safe_resolve_under_root(root, "ok.py").name, "ok.py")
            for bad in ("../../etc/passwd", "../secret.txt", "ok.py\x00.txt"):
                with self.assertRaises(RepoSafetyError):
                    safe_resolve_under_root(root, bad)
            for bad_ref in ("--upload-pack=evil", "main..bad", "a;rm -rf /", ""):
                with self.assertRaises(RepoSafetyError):
                    validate_git_ref(bad_ref)

    def test_git_incremental_diff_regression_and_fail_on_gate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "demo_git"
            repo.mkdir()
            subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "dev@example.com"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "Dev"], cwd=repo, check=True)

            (repo / "db.py").write_text(
                "def get_item(cursor, item_id):\n    cursor.execute('SELECT * FROM items WHERE id = ?', (item_id,))\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-m", "Safe baseline"], cwd=repo, check=True, capture_output=True)

            base_bundle = run_full_pipeline(repo, allow_network_osv=False, enable_semgrep=False)
            self.assertEqual(len(base_bundle["findings"]), 0)

            subprocess.run(["git", "checkout", "-b", "feat-sqli"], cwd=repo, check=True, capture_output=True)
            (repo / "db.py").write_text(
                "def get_item(cursor, item_id):\n    cursor.execute(f'SELECT * FROM items WHERE id = {item_id}')\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-m", "Introduce SQLi"], cwd=repo, check=True, capture_output=True)

            base_file = Path(td) / "baseline.json"
            base_file.write_text(json.dumps(base_bundle), encoding="utf-8")
            out_json = Path(td) / "diff_audit.json"

            # Verify --fail-on high returns exit code 3 on confirmed SQLi
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "audit.py"),
                    str(repo),
                    "--base",
                    "main",
                    "--head",
                    "feat-sqli",
                    "--baseline",
                    str(base_file),
                    "--fail-on",
                    "high",
                    "--no-network",
                    "--no-semgrep",
                    "--format",
                    "json",
                    "--output",
                    str(out_json),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 3, proc.stderr)
            diff_bundle = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(diff_bundle["regression"]["new_count"], 1)
            self.assertEqual(compute_regression_diff([], diff_bundle)["fixed_count"], 1)


if __name__ == "__main__":
    unittest.main()
