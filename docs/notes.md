# Notes: fields, false positives, validation record

## Field mapping (audit.k8s.io/v1 -> SPL)

| Sigma field | Audit event path | SPL field used |
|---|---|---|
| `user.username` | `.user.username` | `user.username` |
| `impersonatedUser.username` | `.impersonatedUser.username` | `impersonatedUser.username` |
| `verb` | `.verb` | `verb` |
| `objectRef.resource` | `.objectRef.resource` | `objectRef.resource` |
| `objectRef.subresource` | `.objectRef.subresource` | `objectRef.subresource` |

The SPL emitted by `sigma convert --without-pipeline` assumes those dotted names survive field extraction. If your pipeline flattens keys (e.g. `objectRef_resource`), regenerate with a pipeline or alias fields in the search.

## False-positive sources

- **Anonymous impersonation (#6732)**: `impersonatedUser.username=*` matches any impersonation attempt by `system:anonymous`, including probes that are immediately rejected. If you only care about successful impersonation, add `objectRef.apiVersion=*`-style response filtering or correlate with the apiserver audit `responseStatus.code` (200/201).
- **Anonymous privileged write (#6736)**: some controllers and bootstrap jobs legitimately write `configmaps`/`events`; the rule excludes `events` already, but monitoring agents may write `configmaps`. Baseline before alerting.
- **Node proxy (#6739)**: `kubectl get --raw /api/v1/nodes/<node>/proxy/...` is a legitimate troubleshooting path for cluster admins. Alert on anonymous/authenticated non-admin subjects only; the rule itself has no subject filter upstream.

## Validation record (2026-12-09)

- `sigma check --fail-on-error --fail-on-issues` on all three rule files: **0 errors, 0 condition errors, 0 issues**.
- `sigma convert -t splunk --without-pipeline` succeeded for all three; output committed under `queries/`.
- Tested against a real cluster? **No.** The rules and the policy were validated statically only (sigma-cli 4.1.2 / sigma 0.21.0 validators). Deploy to a staging cluster and replay audit events before production alerts.

- 模拟器：`sim/audit_policy_sim.py` 复现 first-match-wins；`python -m pytest sim -q` 8/8。注意：`pods` 条目会保守匹配 `pods/exec`（提高可见性），测试已固定该行为。
