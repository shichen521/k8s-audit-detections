# Audit policy test matrix

What each rule in `audit-policy.yaml` is expected to record, checked against
`sim/events.jsonl` and the randomized fuzzer. Levels come from the first
matching rule; "invisible" means no rule matched and the event is not audited.

| # | Event | Matching rule | Level | Why it matters |
|---|-------|---------------|-------|----------------|
| 1 | anonymous `list secrets` | rule 0 (anonymous) | Metadata | anonymous reads are recorded, with `objectRef` for triage |
| 2 | anonymous `create pods` | rule 0 (anonymous) | Metadata | anonymous writes are recorded even if the write rule is lower |
| 3 | `create secret` by admin | rule 1 (sensitive writes) | RequestResponse | object body is kept, not just the request line |
| 4 | `get nodes/proxy` by admin | rule 2 (nodes/proxy) | RequestResponse | proxy access is visible; command payload is not in the audit log |
| 5 | `list pods` by dev | none (fallback is writes only) | invisible | reads outside the sensitive list are not audited, by design |
| 6 | `create deployments` by dev | rule 3 (write fallback) | Metadata | write recon outside the sensitive list stays visible |
| 7 | `delete rolebinding` | rule 1 (sensitive writes) | RequestResponse | RBAC tampering keeps the deleted object |
| 8 | `create pods/exec` | rule 1 (pods entry) | RequestResponse | conservative match: `pods` entry covers the `exec` subresource too |

Rules are evaluated top-down and the first match wins, so the anonymous rule
(#1/#2 above) intentionally outranks the sensitive-write rule: anonymous writes
stay at `Metadata` and the fuzzer reports that as a deliberate advisory, not a
gap. `sim/audit_policy_fuzz.py` exits non-zero (with `--fail-on-gap`) only when a
write to secrets/roles/rolebindings is invisible.
