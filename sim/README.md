# audit policy simulator

`audit_policy_sim.py` answers one narrow question: **for a given audit event, which policy rule matches first and at what level?** It is a review aid for `../audit-policy.yaml`, not a substitute for the apiserver evaluator.

## Why

Audit policy mistakes are silent: rules are evaluated top-down, the first match wins, and an event that matches nothing is not audited at all. This harness makes those three behaviours visible in a test suite, so changes to the policy are reviewed against events instead of intuition.

## What it implements

- rule order and first-match-wins semantics;
- `users`, `userGroups`, `verbs`, `resources` (`group/resource[/subresource]`), `namespaces`, and literal or `prefix*` `nonResourceURLs`;
- `*` wildcards for users, verbs, groups, resources and URLs;
- an event that matches no rule resolves to `None` (not audited).

## What it does not implement

- stage *semantics* beyond `omitStages`: stages do not participate in rule matching, and `simulate()` only filters events whose `stage` is listed in `omitStages`;
- `requestURI` regex matching and field validation against a real Event schema; `resourceNames` are supported per resource entry;
- admission, RBAC authorisation, or anything that would prove the policy is *sufficient* for a real cluster.

Subresource matching is intentionally conservative: a policy entry without a subresource (for example `pods`) also matches requests that carry one (`pods/exec`). That raises an event's audit level rather than hiding it; the test suite pins this behaviour so it cannot change silently.

## Usage

```bash
python3 -m pip install pyyaml pytest
python3 sim/audit_policy_sim.py --policy audit-policy.yaml --events sim/events.jsonl
python3 -m pytest sim -q
```

The `events.jsonl` file is synthetic: one audit event per line, chosen to exercise each rule plus two non-matches. Add your own events to test a policy change before proposing it.

## Diffing two policies

`audit_policy_diff.py` reads the same event log against an old and a new policy
and prints, per event, the old level/rule and the new one:

```bash
python3 sim/audit_policy_diff.py --old audit-policy-v1.yaml --new audit-policy.yaml --events sim/events.jsonl
```

With `--fail-on-change` the command exits non-zero when any event changes level
or matching rule, so a policy edit can be gated in CI. A reordering that keeps
every level but moves events between rules still counts as a change: the rule
index is part of the output.

## Randomized coverage check

`audit_policy_fuzz.py` generates a deterministic stream of synthetic events and
reports the two silent failure modes:

- **invisible events** — they match no rule, so they are never audited;
- **weak coverage** — writes to sensitive resources (secrets, roles,
  rolebindings) that are recorded below `RequestResponse`, so the object body is
  missing even though the request is visible.

```bash
python3 sim/audit_policy_fuzz.py --policy audit-policy.yaml --n 3000 --seed 7
```

`--fail-on-gap` exits non-zero when a *sensitive write* is invisible (the case
the policy must never allow). With this policy, anonymous writes are deliberately
recorded at `Metadata` by rule 0, and plain reads outside the sensitive list stay
unaudited to keep volume down — both show up as advisories, not gaps.
