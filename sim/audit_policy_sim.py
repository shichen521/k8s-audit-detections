#!/usr/bin/env python3
"""Small, dependency-light simulator for Kubernetes audit policy matching.

It answers one question only: given an `audit.k8s.io/v1` Policy and an audit
event, which rule matches first and what audit level does that produce?

This is a test harness for policy files (such as ../audit-policy.yaml), not a
replacement for the apiserver. It implements the matching subset used by the
policy in this repository: users, userGroups, verbs, resources
(group/resource/subresource) and namespaces. nonResourceURLs are matched on a
literal/prefix basis. Stages (omitStages) do not affect rule matching and are
ignored here.

Matching notes:
- The first rule whose every specified field matches wins, exactly like the
  apiserver policy evaluator; afterwards rules are not considered.
- When a policy resource entry has no subresource, it matches the resource with
  or without a subresource. When it has one (`nodes/proxy`), the subresource
  must match. `*` matches everything.
- `level: None` rules exist in Kubernetes but are not used by our policy; we
  still honour them.
- An event that matches no rule is not audited (the apiserver default is None).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml


def _match_list(policy_values, event_value):
    """Empty policy list means 'any'. Otherwise exact match or '*'."""
    if not policy_values:
        return True
    return event_value in policy_values or "*" in policy_values


def _match_group(policy_group, event_group):
    return policy_group in (None, "", "*") or policy_group == event_group


def _match_resource_item(item, event_resource, event_subresource):
    if item == "*":
        return True
    if "/" in item:
        resource, subresource = item.split("/", 1)
        return event_resource == resource and event_subresource == subresource
    # No subresource in the policy entry: match the base resource whether or
    # not the request targets a subresource (conservative, raises visibility).
    return event_resource == item


def _match_resources(policy_resources, event):
    object_ref = event.get("objectRef") or {}
    event_resource = object_ref.get("resource")
    event_subresource = object_ref.get("subresource")
    event_group = object_ref.get("apiGroup", "")

    for entry in policy_resources:
        if not _match_group(entry.get("group"), event_group):
            continue
        names = entry.get("resources") or []
        if not names:
            continue
        if any(_match_resource_item(name, event_resource, event_subresource) for name in names):
            return True
    return False


def _match_non_resource_urls(policy_urls, event):
    if not policy_urls:
        return True
    request_uri = event.get("requestURI", "")
    for url in policy_urls:
        if url == "*" or request_uri == url:
            return True
        if url.endswith("*") and request_uri.startswith(url[:-1]):
            return True
    return False


def _match_resourceNames(names, event):
    if not names:
        return True
    return (event.get("objectRef") or {}).get("name") in names


def _rule_matches(rule, event):
    user = (event.get("user") or {}).get("username", "")
    groups = (event.get("user") or {}).get("groups") or []
    object_ref = event.get("objectRef") or {}

    if "users" in rule and not _match_list(rule.get("users"), user):
        return False
    if "userGroups" in rule:
        if not any(g in rule["userGroups"] for g in groups):
            return False
    if "verbs" in rule and not _match_list(rule.get("verbs"), event.get("verb")):
        return False
    if "resources" in rule:
        if not _match_resources(rule["resources"], event):
            return False
        # resourceNames only restrict entries that declare it; entries without
        # it keep matching every name.
        named = [entry for entry in rule["resources"] if entry.get("resourceNames")]
        if named:
            object_ref = event.get("objectRef") or {}
            event_resource = object_ref.get("resource")
            event_subresource = object_ref.get("subresource")
            event_group = object_ref.get("apiGroup", "")
            ok = False
            for entry in named:
                if not _match_group(entry.get("group"), event_group):
                    continue
                if not any(
                    _match_resource_item(name, event_resource, event_subresource)
                    for name in entry.get("resources") or []
                ):
                    continue
                if _match_resourceNames(entry["resourceNames"], event):
                    ok = True
                    break
            if not ok:
                return False
    if "namespaces" in rule and not _match_list(rule.get("namespaces"), object_ref.get("namespace")):
        return False
    if "nonResourceURLs" in rule and not _match_non_resource_urls(rule["nonResourceURLs"], event):
        return False
    return True


def match_for_event(policy, event):
    """Return (level, rule_index, rule) for one event. level is None when no rule matches."""
    for index, rule in enumerate(policy.get("rules") or []):
        if _rule_matches(rule, event):
            return rule.get("level"), index, rule
    return None, None, None


def level_for_event(policy, event):
    """Return (level, rule_index) for one event. level is None when no rule matches."""
    level, index, _rule = match_for_event(policy, event)
    return level, index


def simulate(policy_path, events_path):
    policy = yaml.safe_load(Path(policy_path).read_text(encoding="utf-8"))
    policy_omit = set(policy.get("omitStages") or [])
    results = []
    for line_number, line in enumerate(Path(events_path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        event = json.loads(line)
        level, rule_index, matched_rule = match_for_event(policy, event)
        # omitStages is declared per rule (and optionally at the policy level);
        # a stage listed by the matched rule is dropped from the log entirely.
        omit_stages = policy_omit | set((matched_rule or {}).get("omitStages") or [])
        if level is not None and event.get("stage") in omit_stages:
            level = "OMITTED"
        results.append(
            {
                "line": line_number,
                "stage": event.get("stage"),
                "user": (event.get("user") or {}).get("username"),
                "verb": event.get("verb"),
                "resource": (event.get("objectRef") or {}).get("resource"),
                "subresource": (event.get("objectRef") or {}).get("subresource"),
                "namespace": (event.get("objectRef") or {}).get("namespace"),
                "level": level,
                "rule_index": rule_index,
            }
        )
    return results


def main(argv=None):
    parser = argparse.ArgumentParser(description="Simulate Kubernetes audit policy matching")
    parser.add_argument("--policy", default="../audit-policy.yaml")
    parser.add_argument("--events", default="events.jsonl")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of a table")
    args = parser.parse_args(argv)

    results = simulate(args.policy, args.events)
    if args.json:
        print(json.dumps(results, indent=2))
        return 0

    width = max((len(r["resource"] or "") for r in results), default=8)
    print(f"{'line':>4}  {'level':<15} {'rule':<4} {'verb':<8} {'resource':<{width}} {'user'}")
    for r in results:
        sub = f"{r['resource']}/{r['subresource']}" if r["subresource"] else (r["resource"] or "-")
        print(
            f"{r['line']:>4}  {str(r['level']):<15} {str(r['rule_index']):<4} "
            f"{str(r['verb']):<8} {sub:<{width}} {r['user']}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
