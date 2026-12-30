# Independent Adversarial Verification Protocol

Every candidate finding — whether emitted by deterministic scripts or proposed
during contextual code review — must survive an explicit challenge before it
can be labeled `confirmed`.

## Candidate JSON Schema (for `--candidates`)

When writing contextual findings to `.riven-audit/ai_candidates.json` for
on-disk verification via `audit.py --candidates`, use this exact structure:

```json
{
  "candidates": [
    {
      "finding_type": "vulnerability",
      "category": "idor",
      "cwe_id": "CWE-639",
      "title": "Cross-user invoice read in GET /invoices/{invoice_id}",
      "description": "Handler authenticates caller but fetches invoice by ID without checking invoice.owner_id == current_user.id.",
      "file_path": "src/api/invoices.py",
      "start_line": 42,
      "end_line": 49,
      "entry_point": "GET /invoices/{invoice_id} (get_invoice)",
      "attack_path_summary": "Authenticated user -> GET /invoices/<other_id> -> missing owner filter -> unauthorized invoice read",
      "missing_control": "Ownership predicate (`Invoice.owner_id == current_user.id`) in query",
      "exploitation_conditions": "Any authenticated user who knows or guesses another invoice ID.",
      "impact": "Unauthorized disclosure of other users' billing records.",
      "severity": "high",
      "confidence": 0.85,
      "remediation": "Filter the query by `Invoice.owner_id == current_user.id` and return 404 when unmatched.",
      "source_tool": "agent:authentication"
    }
  ]
}
```

## Challenge Checklist (Try to Disprove Every Candidate)

For each candidate, inspect the actual file and callers and answer:

1. **Exact Existence**: Do `file_path` and `start_line..end_line` exist verbatim on disk?
2. **Reachability**: Can external or untrusted input reach this code path in production (not dead code, not test-only fixture, not unreachable branch)?
3. **Mitigating Controls**: Check router-level dependencies, global middleware (`app.add_middleware`, `app.use`), Pydantic/Zod validators, ORM parameterization, and caller sanitization. Does an existing control block exploitation?
4. **Exploitability Realism**: Are the required attacker preconditions realistic for this application's threat model?
5. **Correct Classification**:
   - `vulnerability`: Exploitable weakness crossing a trust boundary.
   - `defense_in_depth`: Hardening improvement where no direct exploit path is proven (e.g., missing security header, hardcoded `DEBUG=True` without proven prod exposure).
   - `code_quality`: Maintainability/hygiene issue without direct security impact.
   - `speculative`: Concern requiring unproven assumptions about external runtime infrastructure.

## Verdict Rules

| Verdict | Required Proof |
|---|---|
| `confirmed` | Exact file/line verified on disk + reachable path + no mitigating control found across target and callers + concrete impact. |
| `needs_validation` | Valid code evidence on disk, but exploitability depends on runtime configuration, external gateway/WAF, or uninspected cross-service callers. |
| `rejected` | File/lines invalid, dead/test-only code, or concrete mitigating control confirmed in source. State the exact file/line of the mitigating control. |
