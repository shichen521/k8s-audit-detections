"""Tests for audit_policy_diff: catch level/rule flips introduced by an edit."""

import tempfile
from pathlib import Path

import yaml
import pytest

from audit_policy_diff import diff_policies, render


EVENTS = [
    {"verb": "list", "stage": "ResponseComplete", "user": {"username": "system:anonymous"},
     "objectRef": {"resource": "secrets", "namespace": "default"}},
    {"verb": "list", "stage": "ResponseComplete", "user": {"username": "dev"},
     "objectRef": {"resource": "pods", "namespace": "default"}},
]


def write(path, text):
    Path(path).write_text(text, encoding="utf-8")


@pytest.fixture()
def events(tmp_path):
    path = tmp_path / "events.jsonl"
    import json

    path.write_text("\n".join(json.dumps(event) for event in EVENTS) + "\n", encoding="utf-8")
    return path


def policy(**rules):
    return {"apiVersion": "audit.k8s.io/v1", "kind": "Policy", "rules": [rules]}


def test_identical_policies_report_nothing(tmp_path, events):
    a = tmp_path / "a.yaml"
    b = tmp_path / "b.yaml"
    write(a, yaml.safe_dump(policy(level="Metadata", verbs=["list"])))
    write(b, yaml.safe_dump(policy(level="Metadata", verbs=["list"])))
    assert diff_policies(a, b, events) == []


def test_rule_reorder_is_detected_even_when_levels_match(tmp_path, events):
    old = tmp_path / "old.yaml"
    new = tmp_path / "new.yaml"
    write(old, yaml.safe_dump({
        "rules": [
            {"level": "RequestResponse", "verbs": ["list"], "resources": [{"group": "", "resources": ["secrets"]}]},
            {"level": "Metadata", "verbs": ["list"]},
        ]
    }))
    write(new, yaml.safe_dump({
        "rules": [
            {"level": "Metadata", "verbs": ["list"]},
            {"level": "RequestResponse", "verbs": ["list"], "resources": [{"group": "", "resources": ["secrets"]}]},
        ]
    }))
    changes = diff_policies(old, new, events)
    # anonymous secret read flips from RequestResponse to Metadata; the pod list
    # keeps Metadata but moves from rule 1 to rule 0.
    assert len(changes) == 2
    assert changes[0]["line"] == 1
    assert changes[0]["old"] == "RequestResponse"
    assert changes[0]["new"] == "Metadata"
    assert (changes[1]["old_rule"], changes[1]["new_rule"]) == (1, 0)


def test_narrowing_to_namespace_hides_events(tmp_path, events):
    old = tmp_path / "old.yaml"
    new = tmp_path / "new.yaml"
    write(old, yaml.safe_dump(policy(level="Metadata", verbs=["list"])))
    write(new, yaml.safe_dump(policy(level="Metadata", verbs=["list"], namespaces=["kube-system"])))
    changes = diff_policies(old, new, events)
    assert {change["line"] for change in changes} == {1, 2}
    assert all(change["new"] == "None" for change in changes)


def test_render_mentions_rule_numbers(tmp_path, events):
    old = tmp_path / "old.yaml"
    new = tmp_path / "new.yaml"
    write(old, yaml.safe_dump(policy(level="Metadata", verbs=["list"])))
    write(new, yaml.safe_dump(policy(level="None")))
    changes = diff_policies(old, new, events)
    out = render(changes)
    assert "r0" in out
    assert "->" in out


def test_cli_fail_on_change_exit_code(tmp_path, events, capsys):
    import audit_policy_diff

    old = tmp_path / "old.yaml"
    new = tmp_path / "new.yaml"
    write(old, yaml.safe_dump(policy(level="Metadata", verbs=["list"])))
    write(new, yaml.safe_dump(policy(level="None")))
    assert audit_policy_diff.main(["--old", str(old), "--new", str(new), "--events", str(events)]) == 0
    assert audit_policy_diff.main(
        ["--old", str(old), "--new", str(new), "--events", str(events), "--fail-on-change"]
    ) == 1
    assert "no changes" not in capsys.readouterr().out
