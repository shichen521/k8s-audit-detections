"""Randomized coverage check for an audit policy.

Generates a deterministic stream of synthetic audit events, replays it through
the policy, and reports the two ways an audit policy silently fails:

1. events that match no rule and are therefore never audited;
2. writes to sensitive resources (secrets, roles, rolebindings) that are
   captured below RequestResponse, so the object body/command is missing even
   though *something* was recorded.

Usage:
    python3 sim/audit_policy_fuzz.py --policy audit-policy.yaml --n 2000 --seed 7
    python3 sim/audit_policy_fuzz.py ... --fail-on-gap   # non-zero when gaps exist
"""

import argparse
import json
import random
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from audit_policy_sim import level_for_event  # noqa: E402

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.stderr.write("Missing dependency: pyyaml\n")
    raise SystemExit(2)

USERS = [
    ("system:anonymous", []),
    ("dev@example.com", ["system:authenticated"]),
    ("ci@example.com", ["system:authenticated", "ci"]),
    ("admin@example.com", ["system:masters"]),
]

NAMESPACES = ["default", "kube-system", "payments"]

# (verb, resource, subresource, apiGroup, weight)
TARGETS = [
    ("get", "pods", None, "", 6),
    ("list", "pods", None, "", 5),
    ("create", "pods", None, "", 3),
    ("delete", "pods", None, "", 1),
    ("get", "pods", "exec", "", 2),
    ("create", "pods", "exec", "", 2),
    ("get", "pods", "log", "", 2),
    ("list", "secrets", None, "", 2),
    ("get", "secrets", None, "", 4),
    ("create", "secrets", None, "", 2),
    ("update", "secrets", None, "", 1),
    ("list", "configmaps", None, "", 2),
    ("delete", "configmaps", None, "", 1),
    ("create", "deployments", None, "apps", 2),
    ("update", "deployments", None, "apps", 1),
    ("create", "roles", None, "rbac.authorization.k8s.io", 1),
    ("create", "rolebindings", None, "rbac.authorization.k8s.io", 2),
    ("delete", "rolebindings", None, "rbac.authorization.k8s.io", 1),
    ("get", "nodes", None, "", 2),
    ("get", "nodes", "proxy", "", 3),
]

SENSITIVE_WRITES = {("create", "secrets"), ("update", "secrets"), ("delete", "secrets"),
                    ("create", "roles"), ("create", "rolebindings"), ("delete", "rolebindings")}


def generate(n, seed=0):
    rng = random.Random(seed)
    verbs = [t[0] for t in TARGETS]
    weights = [t[4] for t in TARGETS]
    events = []
    for _ in range(n):
        verb, resource, subresource, group, _ = rng.choices(TARGETS, weights=weights, k=1)[0]
        username, groups = rng.choice(USERS)
        namespace = rng.choice(NAMESPACES)
        object_ref = {"resource": resource, "namespace": namespace}
        if group:
            object_ref["apiGroup"] = group
        if subresource:
            object_ref["subresource"] = subresource
        if verb in ("get", "update", "delete", "patch") and resource != "nodes" and rng.random() < 0.7:
            object_ref["name"] = f"{resource[:4]}-{rng.randint(1, 50)}"
        events.append(
            {
                "stage": "ResponseComplete",
                "verb": verb,
                "user": {"username": username, "groups": groups},
                "objectRef": object_ref,
                "requestURI": f"/api/v1/namespaces/{namespace}/{resource}"
                + (f"/{subresource}" if subresource else ""),
            }
        )
    return events


def analyze(policy, events):
    level_counts = Counter()
    invisible = []
    weak_sensitive = []
    for event in events:
        level, _ = level_for_event(policy, event)
        if level is None:
            level_counts["NONE"] += 1
            invisible.append(event)
            if (event["verb"], event["objectRef"]["resource"]) in SENSITIVE_WRITES:
                weak_sensitive.append((event, "NONE"))
            continue
        level_counts[level] += 1
        key = (event["verb"], event["objectRef"]["resource"])
        if key in SENSITIVE_WRITES and level != "RequestResponse":
            weak_sensitive.append((event, level))
    return {
        "total": len(events),
        "levels": dict(level_counts),
        "invisible": invisible,
        "weak_sensitive": weak_sensitive,
    }


def _describe(event):
    ref = event["objectRef"]
    resource = ref["resource"]
    if ref.get("subresource"):
        resource = f"{resource}/{ref['subresource']}"
    return f"{event['verb']} {resource} ns={ref.get('namespace')} user={event['user']['username']}"


def render(result):
    lines = [
        f"events={result['total']} levels={json.dumps(result['levels'], sort_keys=True)}",
        f"invisible events: {len(result['invisible'])}",
        f"sensitive writes below RequestResponse: {len(result['weak_sensitive'])}",
    ]
    for event, level in result["weak_sensitive"][:10]:
        lines.append(f"  {_describe(event)} -> {level}")
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--policy", required=True)
    parser.add_argument("--n", type=int, default=2000)
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--fail-on-gap", action="store_true")
    args = parser.parse_args(argv)

    policy = yaml.safe_load(Path(args.policy).read_text(encoding="utf-8"))
    result = analyze(policy, generate(args.n, args.seed))
    if args.json:
        sys.stdout.write(json.dumps(result, default=str) + "\n")
    else:
        sys.stdout.write(render(result))
    if args.fail_on_gap and (result["invisible"] and any(
        (event["verb"], event["objectRef"]["resource"]) in SENSITIVE_WRITES
        for event in result["invisible"]
    )):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
