"""Compare two audit policies over one event log.

Turns "reviewing an audit policy edit" into an event-level diff: which events
changed level or matching rule, and which went from audited to invisible.

Usage:
    python3 sim/audit_policy_diff.py --old old.yaml --new new.yaml --events events.jsonl
    python3 sim/audit_policy_diff.py ... --fail-on-change   # non-zero exit when anything changed
"""

import argparse
import io
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from audit_policy_sim import level_for_event  # noqa: E402

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.stderr.write("Missing dependency: pyyaml\n")
    raise SystemExit(2)


def _load_events(path):
    events = []
    for line_number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        import json

        events.append((line_number, json.loads(line)))
    return events


def diff_policies(old_policy_path, new_policy_path, events_path):
    old_policy = yaml.safe_load(Path(old_policy_path).read_text(encoding="utf-8"))
    new_policy = yaml.safe_load(Path(new_policy_path).read_text(encoding="utf-8"))
    old_omit = set(old_policy.get("omitStages") or [])
    new_omit = set(new_policy.get("omitStages") or [])
    changes = []
    for line_number, event in _load_events(events_path):
        old_level, old_rule = (None, None)
        if event.get("stage") not in old_omit:
            old_level, old_rule = level_for_event(old_policy, event)
        new_level, new_rule = (None, None)
        if event.get("stage") not in new_omit:
            new_level, new_rule = level_for_event(new_policy, event)
        if (old_level, old_rule) != (new_level, new_rule):
            changes.append(
                {
                    "line": line_number,
                    "verb": event.get("verb"),
                    "resource": (event.get("objectRef") or {}).get("resource") or event.get("requestURI"),
                    "subresource": (event.get("objectRef") or {}).get("subresource"),
                    "namespace": (event.get("objectRef") or {}).get("namespace"),
                    "old": old_level if old_level else "None",
                    "old_rule": old_rule,
                    "new": new_level if new_level else "None",
                    "new_rule": new_rule,
                }
            )
    return changes


def render(changes):
    if not changes:
        return "no changes: every event keeps its level and matching rule\n"
    lines = [f"{'line':>4}  {'verb':<8} {'resource':<22} {'old':<18} -> {'new':<18}"]
    for change in changes:
        resource = change["resource"] or ""
        if change["subresource"]:
            resource = f"{resource}/{change['subresource']}"
        old_rule = f"r{change['old_rule']}" if change["old_rule"] is not None else "-"
        new_rule = f"r{change['new_rule']}" if change["new_rule"] is not None else "-"
        lines.append(
            f"{change['line']:>4}  {change['verb']:<8} {resource:<22} "
            f"{(change['old'] + ' ' + old_rule):<18} -> {(change['new'] + ' ' + new_rule):<18}"
        )
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--old", required=True)
    parser.add_argument("--new", required=True)
    parser.add_argument("--events", required=True)
    parser.add_argument("--fail-on-change", action="store_true")
    args = parser.parse_args(argv)

    changes = diff_policies(args.old, args.new, args.events)
    sys.stdout.write(render(changes))
    if args.fail_on_change and changes:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
