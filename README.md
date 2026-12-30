# RIVEN Security Audit Skill (`riven-security-audit`)

An open-source, zero-dependency **AI Agent Skill** for evidence-backed code security auditing across **Claude Code, Gemini CLI, Antigravity, OpenAI Codex, Cursor, Windsurf, GitHub Copilot, and OpenCode**.

Most security skills are prompt-only templates that skim random files and invent scores. `riven-security-audit` pairs a deterministic **Python 3.10+ standard-library** analysis engine (`scripts/`) with a strict **6-phase audit & independent adversarial verification protocol** (`SKILL.md` + `references/`):

- **Zero external dependencies**: No `pip install`, no Docker daemon, no web dashboard or database required.
- **Anti-hallucination verification gate**: Every finding is checked against actual files and line numbers on disk; non-existent paths, out-of-bounds lines, and safe mitigated controls are automatically rejected.
- **No fabricated metrics**: Zero letter grades, zero "87/100" security scores, and zero claims that a repository is secure just because no findings were emitted.
- **Transparent Audit Coverage Ledger**: Explicitly lists every reviewed file, skipped test file, `.rivenignore` exclusion, inline suppression, failed file, and unavailable analyzer.

---

## Installation

### 1. Universal Agent Skills CLI (`skills.sh`)

Works with Claude Code, Codex, Cursor, Gemini CLI, Windsurf, OpenCode, and other Agent Skills-compatible tools:

```bash
npx skills add Kaushal0830/riven
```

### 2. Clone & Install for All Agents (Windows / macOS / Linux)

```bash
git clone https://github.com/Kaushal0830/riven.git
cd riven
```

**Windows (PowerShell):**
```powershell
# Install globally for ALL supported agents
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Global -Agent all

# Or install for a single agent globally (antigravity | claude | gemini | codex | cursor | windsurf | opencode)
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Global -Agent claude

# Or install directly inside a specific repository (includes GitHub Copilot .github/skills/)
powershell -ExecutionPolicy Bypass -File .\install.ps1 -TargetRepo C:\path\to\your-repo -Agent all
```

**macOS / Linux:**
```bash
# Install globally for ALL supported agents
./install.sh --global all

# Or install into a specific repository
./install.sh /path/to/your-repo all
```

### Supported Agent Discovery Paths

| Agent | Repository-Scoped Path | Global User Path |
| --- | --- | --- |
| **Antigravity** | `.agents/skills/riven-security-audit/` | `~/.gemini/config/skills/riven-security-audit/` |
| **Claude Code** | `.claude/skills/riven-security-audit/` | `~/.claude/skills/riven-security-audit/` |
| **Gemini CLI** | `.gemini/skills/riven-security-audit/` | `~/.gemini/skills/riven-security-audit/` |
| **OpenAI Codex** | `.agents/skills/riven-security-audit/` | `~/.codex/skills/riven-security-audit/` |
| **Cursor** | `.cursor/skills/riven-security-audit/` | `~/.cursor/skills/riven-security-audit/` |
| **Windsurf** | `.windsurf/skills/riven-security-audit/` | `~/.codeium/windsurf/skills/riven-security-audit/` |
| **GitHub Copilot** | `.github/skills/riven-security-audit/` | _(repository-scoped)_ |
| **OpenCode** | `.agents/skills/riven-security-audit/` | `~/.config/opencode/skills/riven-security-audit/` |

---

## Using the Skill in Your Coding Agent

Once installed, open any repository in your coding agent and ask:

- *"Run a security audit on this repository using `riven-security-audit`."*
- *"Audit `src/auth` for authentication bypass and IDOR vulnerabilities."*
- *"Review the Git diff between `main` and my current branch for security regressions and export SARIF."*

### Six-Phase Audit Workflow

| Phase | Engine / Protocol | What Happens |
| --- | --- | --- |
| **1. Recon & Scoping** | `scripts/recon.py` | Read-only repo indexing, language/framework/route/sink/manifest/import discovery, Git `base..head` diff + 1-hop dependents, prompt-injection trap detection, dynamic review-unit planning. |
| **2. Deterministic Scan** | `scripts/scan.py` | Exact Python AST + intra-procedural taint, JS/TS/React/Next.js & Go structural rules, GitHub Actions & Dockerfile checks, secret scanning (redacted), optional Semgrep (if on PATH), live OSV.dev dependency CVE batch lookups (24h local cache). |
| **3. Contextual Hunting** | Agent + `references/attack-classes.md` | Agent inspects only the files and attack classes relevant to discovered surfaces (cross-file IDOR, business logic, multi-tenant isolation, unsafe LLM tool bindings). |
| **4. On-Disk Evidence Gate** | `scripts/verify.py` | Verifies file existence, line ranges, verbatim source excerpts, and local mitigating controls. Rejects hallucinations and mitigated safe patterns; holds AI-only candidates at `needs_validation`. |
| **5. Adversarial Challenge** | Agent + `references/adversarial-verification.md` | Agent actively attempts to disprove every candidate by checking callers, middleware, validators, and reachability before issuing `confirmed`, `needs_validation`, or `rejected`. |
| **6. Attack Paths & Reports** | `scripts/attack_graph.py` & `scripts/report.py` | Constructs code-backed attack chains (`confirmed` vs `inferred`), baseline regression diff (`new`/`fixed`/`reintroduced`), Audit Coverage Ledger, and Markdown / JSON / SARIF 2.1.0 outputs. |

---

## Standalone CLI & CI/CD Usage

The bundled scripts also run standalone without an AI agent (Python 3.10+ only):

```bash
# Full repository audit (Markdown)
python3 .agents/skills/riven-security-audit/scripts/audit.py /path/to/repo

# Scoped directory audit
python3 .agents/skills/riven-security-audit/scripts/audit.py /path/to/repo --scope src/api

# Incremental Git branch / PR diff with SARIF 2.1.0 export and CI exit gate
python3 .agents/skills/riven-security-audit/scripts/audit.py /path/to/repo \
  --base main --head HEAD \
  --fail-on high \
  --format sarif \
  --output riven.sarif

# Baseline regression tracking across commits
python3 .agents/skills/riven-security-audit/scripts/audit.py /path/to/repo --save-baseline .riven-audit/baseline.json
python3 .agents/skills/riven-security-audit/scripts/audit.py /path/to/repo --baseline .riven-audit/baseline.json

# Strictly offline mode (zero outbound network requests)
python3 .agents/skills/riven-security-audit/scripts/audit.py /path/to/repo --no-network
```

### Exit Codes
- `0`: Audit completed cleanly (or below `--fail-on` threshold).
- `2`: Invalid or unsafe repository path / Git ref.
- `3`: One or more `confirmed` findings met or exceeded `--fail-on <severity>`.

---

## Detection Coverage

| Surface | Deterministic Rules Implemented |
| --- | --- |
| **Python** | SQL injection (f-strings, `+`, `%`, `.format`, SQLAlchemy `text()`), OS command injection (`os.system`, `os.popen`, `subprocess.*` with `shell=True`), `eval`/`exec`, unsafe deserialization (`pickle`, `yaml.load` without `SafeLoader`, `marshal`), SSTI (`render_template_string`, `jinja2.Template`), path traversal, Zip-Slip (`extractall`), SSRF, disabled JWT signature verification, missing auth / IDOR on sensitive routes, mass assignment (`setattr`), weak password hashing (`md5`/`sha1`), unsafe secret logging, LLM prompt injection |
| **JavaScript / TypeScript / React / Next.js** | SQL injection (template literals / concat), `execSync`/`child_process.exec` command injection, `eval`/`Function`, `Object.assign(..., req.body)` / `.create(req.body)` mass assignment, `dangerouslySetInnerHTML` / `.innerHTML` XSS, `res.redirect(req.*)` open redirect, missing auth on sensitive Express / Next.js API routes |
| **Go** | `database/sql` `fmt.Sprintf`/concat SQLi, `exec.Command("sh", "-c", ...)` command injection, `tls.Config{InsecureSkipVerify: true}`, `template.HTML` XSS |
| **CI/CD & Containers** | GitHub Actions `pull_request_target` + PR head checkout RCE, `${{ github.event.* }}` shell script injection, Dockerfile `curl \| sh`, missing non-root `USER` |
| **Secrets & Config** | AWS access keys, private keys, GitHub PATs, Stripe live keys, Slack tokens, DB URLs with inline passwords, hardcoded API/JWT secrets (all masked as `[REDACTED_SECRET]`), wildcard CORS with credentials, TLS `verify=False` |
| **Dependencies** | Live `api.osv.dev` batch CVE/GHSA lookup (with 24h local cache + import reachability check) across `requirements.txt`, `pyproject.toml`, `package.json`, `go.mod` |
| **Optional Native Tools** | Automatically runs `semgrep` if present on `PATH`; otherwise transparently records `skipped_unavailable` |

---

## Auditable Suppressions & Test-File Handling

- **Test files** (`tests/`, `*_test.go`, `*.test.ts`, `test_*.py`) are skipped by default to avoid fixture false positives and transparently recorded in the Audit Coverage Ledger (`--include-tests` overrides).
- **`.rivenignore`**: Add glob patterns at the repository root to exclude generated or vendored paths (`skipped_by_rivenignore`).
- **Inline suppressions**: Add `# riven-ignore: <RULE_ID_OR_CATEGORY>` (or `// riven-ignore: ...`) on the target line or the line above. Every suppressed item is explicitly listed in the final report — never hidden silently.

---

## Repository Structure

```text
.
├── .agents/skills/riven-security-audit/
│   ├── SKILL.md                           # Portable 6-phase audit specification
│   ├── scripts/
│   │   ├── audit.py                       # Unified CLI entrypoint
│   │   ├── recon.py                       # Phase 1: Repository intelligence & Git diff
│   │   ├── scan.py                        # Phase 2: Deterministic analyzers & OSV
│   │   ├── verify.py                      # Phase 3: On-disk evidence & control verifier
│   │   ├── attack_graph.py                # Phase 4: Attack chains & Coverage Ledger
│   │   └── report.py                      # Phase 5: Markdown, JSON, SARIF 2.1.0 & diff
│   └── references/
│       ├── attack-classes.md              # Targeted contextual hunting checklists
│       ├── adversarial-verification.md    # Challenge protocol & candidate JSON schema
│       └── prompt-injection-defense.md    # Untrusted-repository safety rules
├── fixtures/vuln_app/                     # Intentionally vulnerable multi-language benchmark repo
├── tests/test_skill.py                    # Zero-dependency automated test & benchmark suite
├── install.ps1                            # Windows multi-agent installer
├── install.sh                             # macOS / Linux multi-agent installer
├── SECURITY.md                            # Threat model & safety guarantees
└── LICENSE                                # MIT License
```

---

## Reproducible Testing & Benchmark

Run the full automated test suite locally (zero third-party dependencies):

```bash
python3 -m unittest discover -s tests -v
```

Measured on `fixtures/vuln_app/` (Python, TypeScript/React, Go, GitHub Actions, Dockerfile, secrets, plus 5 safe control implementations):
- **Ground-truth true positives detected**: `24 / 24` (`100%` recall)
- **False positives on safe control functions**: `0` (`get_user_safe`, `list_uploads_safe`, `load_yaml_safe`, `read_file_safe`, `safeGoControls`)
- **Automated security checks**: path traversal rejection, unsafe Git ref rejection, prompt-injection trap detection, secret redaction, inline suppression auditing, Git diff regression tracking, and `--fail-on` CI exit gating.

---

## Honest Limitations

- **Language depth**: Deep deterministic rules cover Python, JavaScript/TypeScript/React/Next.js, Go, GitHub Actions YAML, Dockerfiles, secrets, and `PyPI`/`npm`/`Go` manifests. Other languages (Java, Rust, C#, Ruby, PHP) receive secret/config scanning, optional Semgrep (if installed), and contextual agent review, with unanalyzed files marked `not_reviewed` in the Coverage Ledger.
- **Inter-procedural dataflow**: Deterministic rules track intra-procedural flows and 1-hop import blast radius; deeper multi-hop logic flaws rely on the agent's Phase 3 contextual review and Phase 5 adversarial verification.
- **Coverage notice**: Absence of findings is never proof that a codebase is secure.

---

## Security & License

- Threat model & safety guarantees: [SECURITY.md](SECURITY.md)
- License: [MIT](LICENSE)
