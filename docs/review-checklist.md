# Audit policy review checklist

A pre-flight list for reviewing a Kubernetes audit policy before it ships to a cluster. Derived from the mistakes this repo's simulator/fuzzer were built to catch.

## 1. Every rule has a reason to exist

- [ ] Each rule maps to a question you would actually ask during an incident (who did what, with which body).
- [ ] No `level: None` catch-all swallowing everything by accident — a trailing `level: None` with no filters makes the policy a no-op.
- [ ] The policy has an explicit fallback (usually `level: Metadata` for writes) instead of relying on the apiserver default.

## 2. Order is part of the logic

- [ ] First match wins: the most specific rules are at the top, the broad fallback at the bottom.
- [ ] Anonymous/system rules are placed before broad write rules **on purpose** (and the consequence — anonymous writes stay at `Metadata` — is understood).
- [ ] Reordering two rules cannot silently change levels for your top-10 event types (run `audit_policy_diff.py` on a captured event log).

## 3. `omitStages` is per-rule

- [ ] `omitStages` is read from the matched rule; a policy-level list is only a default.
- [ ] `RequestReceived` is not omitted for the paths where you need the request body (it is dropped before the response is seen).
- [ ] The simulator test suite covers the per-rule case (`test_rule_level_omit_stages_drops_matching_stage`).

## 4. Resource matching is exact

- [ ] `resources` entries are plural API resources (`pods`, `secrets`, `rolebindings`), not kind names.
- [ ] Subresources are explicit (`pods/exec`, `nodes/proxy`); matching `pods` does not cover `pods/exec` unless the rule says so.
- [ ] `resourceNames` is used sparingly (it only matches single-object requests, not list/watch).
- [ ] Non-resource paths (`/healthz`, `/metrics`, `/api/v1/nodes/<node>/proxy/...` when audited as non-resource) have their own `nonResourceURLs` rule where needed.

## 5. Body capture is justified

- [ ] `RequestResponse` is limited to the resources where the body contains the evidence (secrets, RBAC objects, exec).
- [ ] Log volume/retention is estimated before enabling `RequestResponse` cluster-wide.
- [ ] Secrets bodies are handled per your compliance rules (audit logs may contain secret payloads).

## 6. Verification before rollout

- [ ] `python3 sim/audit_policy_sim.py --policy policy.yaml --events <sample>.jsonl` reproduces expected levels for the top event types.
- [ ] `audit_policy_fuzz.py --fail-on-gap` reports no invisible sensitive writes.
- [ ] A staging apiserver produces the expected events for one anonymous probe and one `kubectl exec`.
- [ ] Rollback path exists (policy file versioned; `--audit-policy-file` swap is a kube-apiserver restart on most distributions).

## 7. Post-rollout

- [ ] Audit log ingestion maps `objectRef.resource`, `objectRef.subresource`, `user.username`, `impersonatedUser.username` into the detection backend.
- [ ] Alerts are tied to concrete rules (see `queries/`), not to raw log volume.
- [ ] A monthly review checks for new API groups/subresources that need coverage.
