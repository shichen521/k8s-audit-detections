# Audit policy cookbook

Three starting recipes for a cluster audit policy. Every recipe below is
testable with `sim/audit_policy_sim.py` — append the rule block to
`audit-policy.yaml`, add an event to `sim/events.jsonl`, and run the simulator.

## Recipe 1: see secret access, including the request body

```yaml
- level: RequestResponse
  resources:
    - group: ""
      resources: ["secrets"]
  verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]
```

Why `RequestResponse`: a `Metadata` record for `secrets` tells you *that* a token
was read but not *which* secret or by whom in the same request. For incident
response the body is the difference between "someone listed secrets" and "this
service account pulled the registry token".

Cost: volume. If your cluster reads secrets constantly, scope by namespace or
user group, not by dropping the level.

## Recipe 2: silence a noisy system group before the broad rules

Audit policy is first-match-wins, so an exclusion must come first:

```yaml
- level: None
  userGroups: ["system:serviceaccounts:kube-system"]
  namespaces: ["kube-system"]

- level: Metadata
  verbs: ["get", "list", "watch"]
  resources:
    - group: ""
      resources: ["pods", "services"]
```

The common failure is putting the broad `Metadata` rule first: the exclusion
never matches, and every kube-controller-manager read lands in the log.

## Recipe 3: catch exec into pods

In Kubernetes audit, `pods/exec` is a subresource. Match the pod resources and
let the subresource pass, then keep the request stage so the exec command is
visible:

```yaml
- level: Request
  omitStages: ["RequestReceived"]
  resources:
    - group: ""
      resources: ["pods/exec", "pods/attach", "pods/portforward"]
  verbs: ["create", "get"]
```

`Request` records the exec command in `requestObject` for the admission stage on
modern API servers; older versions may still omit it. Test against your build
with the simulator before relying on it.

## What this cookbook does not cover

- Multiple audit sinks: the policy applies per sink; this file is one sink.
- Admission or RBAC effects: audit only records decisions, it does not enforce.
- Log rotation and retention: budget the volume, don't sample away the
  high-value `RequestResponse` events.

Run `python sim/audit_policy_sim.py --policy audit-policy.yaml --events sim/events.jsonl`
after any edit; the simulator reports `rule`, `level`, and whether the request
body was kept.

## Validation record (2026-12-10)

The three recipes were merged into one policy and run against four synthetic
events with `sim/audit_policy_sim.py`:

| event | matched rule | level |
|---|---|---|
| service account reads `secrets` in `app` | recipe 1 | `RequestResponse` |
| kube-system service account lists pods | exclusion | `None` |
| admin execs into a pod (`objectRef.resource: pods`, `subresource: exec`) | recipe 3 | `Request` |
| developer gets a pod | recipe 2 (broad metadata) | `Metadata` |

Note the event shape: the API server reports exec as resource `pods` plus
subresource `exec`; the simulator concatenates them to `pods/exec` for matching.
An event written as `resource: pods/exec` with no subresource becomes
`pods/exec/exec` and will not match.
