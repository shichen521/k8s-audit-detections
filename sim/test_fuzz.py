"""Tests for audit_policy_fuzz: deterministic generation and gap detection."""

import pytest

from audit_policy_fuzz import analyze, generate, render


def policy(rules):
    return {"apiVersion": "audit.k8s.io/v1", "kind": "Policy", "rules": rules}


def test_generation_is_deterministic():
    assert generate(50, seed=1) == generate(50, seed=1)
    assert generate(50, seed=1) != generate(50, seed=2)


def test_generation_covers_several_verbs_and_resources():
    events = generate(300, seed=3)
    verbs = {event["verb"] for event in events}
    resources = {event["objectRef"]["resource"] for event in events}
    assert {"get", "list", "create", "delete"} <= verbs
    assert {"pods", "secrets", "nodes"} <= resources
    assert any(event["objectRef"].get("subresource") for event in events)


def test_uncovered_secret_write_is_reported_as_gap():
    # A policy that audits every pod event at RequestResponse reveals secret
    # writes only through the fallback rule below it.
    p = policy([
        {"level": "Metadata", "resources": [{"group": "", "resources": ["pods"]}]},
    ])
    events = generate(400, seed=5)
    result = analyze(p, events)
    assert result["levels"].get("NONE", 0) > 0
    assert any(
        (event["verb"], event["objectRef"]["resource"]) in {("create", "secrets")}
        for event, _level in result["weak_sensitive"]
    )


def test_metadata_only_sensitive_write_is_flagged():
    p = policy([{"level": "Metadata", "resources": [{"group": "", "resources": ["secrets"]}]}])
    events = [{"stage": "ResponseComplete", "verb": "create", "user": {"username": "dev"},
               "objectRef": {"resource": "secrets", "namespace": "default"}}]
    result = analyze(p, events)
    assert result["weak_sensitive"][0][1] == "Metadata"


def test_render_mentions_levels_and_counts():
    p = policy([{"level": "Metadata", "verbs": ["get"]}])
    out = render(analyze(p, generate(20, seed=0)))
    assert "invisible events:" in out
    assert "levels=" in out
