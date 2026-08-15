"""CLI: turn classified Okta events into a markdown triage digest.

Reads classified JSON Lines (as produced by classify.py, typically after
reidentify.py has mapped tokens back to real values) and writes a Markdown
report: a severity summary, then one section per actor, sorted chronologically
within the section. Grouping by actor and keeping events in time order is
what makes a sequence like an MFA reset followed by new-factor enrollment
followed by SSO access read as one continuing situation, without a separate
pass to correlate events into incidents.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict

# Lower rank sorts first -- both for ordering actor groups and, within the
# summary table, for listing severities most-urgent-first. "unclassified"
# means the classifier itself couldn't make a call, which is worth a human's
# attention sooner than a routine low, so it's ranked ahead of medium/low.
SEVERITY_ORDER = {"critical": 0, "high": 1, "unclassified": 2, "medium": 3, "low": 4}
SEVERITY_DISPLAY_ORDER = ("critical", "high", "unclassified", "medium", "low")


def _actor_token(event: dict) -> str:
    actor = event.get("actor") or {}
    return actor.get("id") or actor.get("alternateId") or actor.get("displayName") or "UNKNOWN"


def _severity_rank(event: dict) -> int:
    return SEVERITY_ORDER.get(event["triage"]["severity"], len(SEVERITY_ORDER))


def _group_severity_rank(events: list[dict]) -> int:
    """The best (most urgent) severity rank present in a group of events."""
    return min(_severity_rank(e) for e in events)


def build_digest(events: list[dict]) -> str:
    groups: dict[str, list[dict]] = defaultdict(list)
    for event in events:
        groups[_actor_token(event)].append(event)
    for group in groups.values():
        group.sort(key=lambda e: e.get("published") or "")

    ordered_actors = sorted(
        groups,
        key=lambda actor: (_group_severity_rank(groups[actor]), -len(groups[actor]), actor),
    )

    counts = Counter(e["triage"]["severity"] for e in events)

    lines = ["# Okta Triage Digest", ""]
    lines.append(f"{len(events)} events across {len(groups)} actors.")
    lines.append("")
    lines.append("| severity | count |")
    lines.append("|---|---|")
    for severity in SEVERITY_DISPLAY_ORDER:
        if counts.get(severity):
            lines.append(f"| {severity} | {counts[severity]} |")
    for severity, count in counts.items():
        if severity not in SEVERITY_ORDER:
            lines.append(f"| {severity} | {count} |")
    lines.append("")

    for actor in ordered_actors:
        group = groups[actor]
        worst = min(group, key=_severity_rank)["triage"]["severity"]
        event_word = "event" if len(group) == 1 else "events"
        lines.append(f"## {actor} -- {len(group)} {event_word}, highest severity: {worst}")
        lines.append("")
        for event in group:
            triage = event["triage"]
            outcome = event.get("outcome") or {}
            outcome_text = outcome.get("result") or "?"
            if outcome.get("reason"):
                outcome_text += f" ({outcome['reason']})"
            lines.append(
                f"### {event.get('published', '?')} -- {triage['severity'].upper()} -- {triage['category']}"
            )
            lines.append("")
            lines.append(f"- **eventType:** `{event.get('eventType', '?')}`")
            lines.append(f"- **outcome:** {outcome_text}")
            lines.append(f"- **rationale:** {triage['rationale']}")
            lines.append(f"- **recommended action:** {triage['recommended_action']}")
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build a Markdown triage digest from classified Okta events."
    )
    parser.add_argument("input", nargs="?", help="Classified JSON Lines file. Defaults to stdin.")
    parser.add_argument("--out", help="Output file (Markdown). Defaults to stdout.")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)

    in_ = open(args.input) if args.input else sys.stdin
    try:
        events = [json.loads(line) for line in in_ if line.strip()]
    finally:
        if args.input:
            in_.close()

    if not events:
        print("0 events to digest", file=sys.stderr)
        return 0

    digest = build_digest(events)

    out = open(args.out, "w") if args.out else sys.stdout
    try:
        out.write(digest)
    finally:
        if args.out:
            out.close()

    print(
        f"wrote a digest of {len(events)} events" + (f" to {args.out}" if args.out else ""),
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
