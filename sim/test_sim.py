import json
from pathlib import Path

import yaml

from audit_policy_sim import level_for_event

ROOT = Path(__file__).resolve().parent.parent
POLICY = yaml.safe_load((ROOT / "audit-policy.yaml").read_text(encoding="utf-8"))
EVENTS = [
    json.loads(line)
    for line in (Path(__file__).resolve().parent / "events.jsonl").read_text(encoding="utf-8").splitlines()
    if line.strip()
]


def test_anonymous_reads_are_audited_by_rule_zero():
    level, rule = level_for_event(POLICY, EVENTS[0])
    assert (level, rule) == ("Metadata", 0)


def test_anonymous_writes_match_the_first_rule_too():
    level, rule = level_for_event(POLICY, EVENTS[1])
    assert (level, rule) == ("Metadata", 0), "first match wins, later RequestResponse rule must not apply"


def test_sensitive_write_captures_bodies():
    level, rule = level_for_event(POLICY, EVENTS[2])
    assert (level, rule) == ("RequestResponse", 1)


def test_node_proxy_access_is_captured():
    level, rule = level_for_event(POLICY, EVENTS[3])
    assert (level, rule) == ("RequestResponse", 2)


def test_plain_read_is_not_audited():
    level, rule = level_for_event(POLICY, EVENTS[4])
    assert (level, rule) == (None, None)


def test_other_writes_fall_back_to_metadata():
    level, rule = level_for_event(POLICY, EVENTS[5])
    assert (level, rule) == ("Metadata", 3)


def test_delete_on_rbac_resource_is_captured():
    level, rule = level_for_event(POLICY, EVENTS[6])
    assert (level, rule) == ("RequestResponse", 1)


def test_pod_exec_matches_the_pods_entry_conservatively():
    level, rule = level_for_event(POLICY, EVENTS[7])
    assert (level, rule) == ("RequestResponse", 1), "policy 'pods' entry intentionally matches pods/exec"


def test_resource_names_only_match_the_named_object():
    policy = {
        "rules": [
            {
                "level": "RequestResponse",
                "verbs": ["get"],
                "resources": [
                    {"group": "", "resources": ["secrets"], "resourceNames": ["admin-token"]}
                ],
            }
        ]
    }
    named = {
        "verb": "get",
        "user": {"username": "dev"},
        "objectRef": {"resource": "secrets", "name": "admin-token"},
    }
    other = {
        "verb": "get",
        "user": {"username": "dev"},
        "objectRef": {"resource": "secrets", "name": "app-token"},
    }
    assert level_for_event(policy, named) == ("RequestResponse", 0)
    assert level_for_event(policy, other) == (None, None)


def test_wildcard_resource_entry_matches_any_resource():
    policy = {"rules": [{"level": "Metadata", "verbs": ["create"], "resources": [{"group": "*", "resources": ["*"]}]}]}
    event = {
        "verb": "create",
        "user": {"username": "dev"},
        "objectRef": {"resource": "deployments", "apiGroup": "apps"},
    }
    assert level_for_event(policy, event) == ("Metadata", 0)


def test_request_received_stage_is_omitted_by_simulate(tmp_path):
    from audit_policy_sim import simulate

    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "apiVersion: audit.k8s.io/v1\nkind: Policy\nomitStages: [RequestReceived]\n"
        "rules:\n  - level: Metadata\n    verbs: [get]\n",
        encoding="utf-8",
    )
    events = tmp_path / "events.jsonl"
    events.write_text(
        json.dumps({"stage": "RequestReceived", "verb": "get", "user": {"username": "dev"}}) + "\n"
        + json.dumps({"stage": "ResponseComplete", "verb": "get", "user": {"username": "dev"}}) + "\n",
        encoding="utf-8",
    )
    results = simulate(policy, events)
    assert results[0]["level"] == "OMITTED"
    assert results[1]["level"] == "Metadata"


def test_rule_level_omit_stages_drops_matching_stage(tmp_path):
    from audit_policy_sim import simulate

    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "apiVersion: audit.k8s.io/v1\nkind: Policy\n"
        "rules:\n  - level: Request\n    omitStages: [RequestReceived]\n    verbs: [create]\n",
        encoding="utf-8",
    )
    events = tmp_path / "events.jsonl"
    events.write_text(
        json.dumps({"stage": "RequestReceived", "verb": "create", "user": {"username": "dev"}}) + "\n"
        + json.dumps({"stage": "ResponseComplete", "verb": "create", "user": {"username": "dev"}}) + "\n",
        encoding="utf-8",
    )
    results = simulate(policy, events)
    assert results[0]["level"] == "OMITTED", "rule-level omitStages must drop the stage"
    assert results[1]["level"] == "Request"
