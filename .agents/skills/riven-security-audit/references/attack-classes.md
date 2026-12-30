# Targeted Contextual Hunting Checklists

Load only the sections matching `recon.review_units` from Phase 1. Do not apply
irrelevant checklists to repositories that lack those surfaces.

---

## 1. Injection (`injection`)
Inspect files containing SQL, command, eval, template, deserialization, or file sinks:
- **Second-order & multi-hop SQLi**: Values stored in DB or built in helper functions before reaching `.execute()` / `.raw()` / ORM `text()`.
- **Command injection**: Indirect shell wrappers, `subprocess` calls with `shell=True` passed via kwargs, Node `exec`/`spawn(..., { shell: true })`, or unsafe argument flags (e.g. `git`, `tar`, `find`, `curl` option injection even when `shell=False`).
- **Path traversal & arbitrary file write**: Zip-slip (`tarfile.extractall`, `zipfile.extractall`), symlink following, `os.path.join(base, user_path)` where `user_path` starts with `/` (discarding `base` in Python!).
- **Deserialization & SSTI**: `pickle`, `marshal`, `shelve`, `yaml.load`, `jsonpickle`, dynamic Jinja2/EJS/Handlebars template compilation.

## 2. Authentication & Authorization (`authentication`)
Inspect auth modules, middleware, and every discovered HTTP route:
- **Broken Object-Level Authorization (IDOR / BOLA)**: Route checks authentication (`get_current_user` / `req.user`) but queries `WHERE id = :id` without scoping to `owner_id == current_user.id` or `tenant_id`.
- **Broken Function-Level Authorization (BFLA)**: Admin, billing, or destructive endpoints missing role/permission checks.
- **Token & Session Flaws**: Missing `exp` validation, algorithm confusion (`RS256` vs `HS256`), hardcoded/weak JWT secrets, unrevoked sessions, predictable password reset tokens, non-constant-time secret comparison (`==` instead of `hmac.compare_digest`).

## 3. API Security (`api_security`)
Inspect route handlers, request parsers, and middleware:
- **Mass Assignment**: Binding raw request JSON/form dicts into ORM models or `setattr` loops without explicit field allowlists (`role`, `is_admin`, `tenant_id`, `balance`).
- **SSRF**: Outbound HTTP fetches using user-controlled URLs, webhook URLs, or redirect following that bypasses initial host checks (DNS rebinding, `302` to `169.254.169.254`).
- **CORS / CSRF / Rate Limiting**: Wildcard or reflected `Origin` with credentials enabled; state-changing cookie-authenticated endpoints without CSRF defenses; auth/OTP endpoints missing rate limits.

## 4. Data Security (`data_security`)
Inspect data access layers, storage helpers, serializers, and logging:
- **Cross-Tenant Data Leakage**: Shared caches, global mutable state, or SQL queries missing `tenant_id` filters.
- **Sensitive Data Exposure**: Returning `password_hash`, internal tokens, or PII in API responses or verbose error stack traces.
- **Unsafe Logging & Storage**: Writing secrets/tokens/PII to logs; storing passwords with MD5/SHA1/unsalted hashes instead of Argon2/bcrypt/PBKDF2.

## 5. Dependencies & Supply Chain (`dependency`)
Inspect package manifests and `import_graph`:
- **Reachability**: For each OSV advisory, check whether the vulnerable function/module is actually imported and reachable from application code vs transitive/dev-only.
- **Manifest Hygiene**: Unpinned git URLs, floating `*` versions, post-install scripts, or leaked registry tokens in `.npmrc` / `pip.conf`.

## 6. AI & LLM Security (`ai_llm`)
Inspect ONLY if the repository uses LLM SDKs, prompts, retrieval, or agent tools:
- **Direct & Indirect Prompt Injection**: Untrusted user text, web pages, emails, or RAG documents concatenated into system prompts or mixed without delimiting into privileged instructions.
- **Improper Output Handling**: Passing raw LLM output into `eval`, `exec`, SQL, shell commands, HTML (`dangerouslySetInnerHTML`), or file paths.
- **Over-Privileged Tool Execution**: Agents granted destructive tools (shell, write, DB mutations, outbound webhooks) without schema validation, path/host allowlists, or human confirmation.

## 7. CI/CD Workflows & Container Infrastructure (`ci_infra`)
Inspect `.github/workflows/*.yml` and `Dockerfile*` ONLY if present:
- **GitHub Actions Script Injection**: Direct `${{ github.event.pull_request.title }}`, `body`, `head.ref`, or `issue.body` inside `run:` steps instead of passing through step `env:`.
- **Privileged Fork Execution**: `pull_request_target` workflows checking out and building/running untrusted `github.event.pull_request.head` code with write permissions or secrets.
- **Over-Scoped Permissions**: Missing `permissions: contents: read` or unpinned third-party actions (`@main` / `@master` instead of full commit SHA).
- **Container Hardening**: Piping remote scripts (`curl | sh`) without checksum verification, baking secrets into `ARG`/`ENV`, or running final stages as `root`.

