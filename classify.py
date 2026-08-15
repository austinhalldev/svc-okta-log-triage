"""CLI: send redacted Okta System Log events to the Claude API for security triage.

Reads redacted JSON Lines (as produced by main.py / redact.py), sends events to
Claude in batches, and asks for structured JSON back: severity, category,
rationale, and a recommended action. Output is classified JSON Lines -- each
line is the original event plus a "triage" object -- ready for reidentify.py.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

import anthropic
from dotenv import load_dotenv

from redact import PseudonymMapper, RedactionLeakError, verify_no_leaks

SEVERITIES = ("low", "medium", "high", "critical")

SYSTEM_PROMPT = """\
You are a security triage assistant for an Okta System Log, working for an IT \
or IAM team that manages their tenant without a dedicated security operations \
team. Your job is to help them find the handful of events in a day that are \
actually worth a human's attention.

The events you receive have already been pseudonymized: person and device \
identifiers (fields like actor.id, actor.alternateId, actor.displayName, IP \
addresses, device names/ids, city, postal code) are replaced with opaque \
tokens such as USER_003, IP_012, DEVICE_004, GEO_007. The same real-world \
entity always gets the same token, so reason about patterns across events -- \
"the same actor", "the same source", "a device seen for the first time" -- \
by comparing tokens for equality. Never guess what a token's real value might \
be, and never treat two different tokens as related just because they look \
similar.

Fields that were NOT redacted -- eventType, outcome, severity, published, \
securityContext (including risk level and userBehaviors), authenticationContext, \
and non-person target entities like AppInstance/UserGroup/Policy -- are the \
actual signal. Base your judgment on them.

For each event, decide:

- severity: one of "low", "medium", "high", "critical" -- how urgently does a \
human need to look at this? These are anchors, not just labels -- calibrate \
against the examples, not just the names:
    - "critical": converging evidence that an account is actually being taken \
over or an attacker has actually gained access. Example: a SUCCESS outcome \
for an actor token immediately after a burst of FAILURE outcomes for that \
same token (credential stuffing that then succeeded), or an admin role/\
privilege grant (user.account.privilege.grant) onto an account with no prior \
history of holding privileged access.
    - "high": a real attack technique in progress, or a high-value control \
being bypassed, without confirmed compromise yet. Example: several FAILURE \
or DENY outcomes against one actor token in a short window with no eventual \
success (brute force that didn't land), or an MFA factor being reset or a \
new authenticator enrolled (user.mfa.factor.*) shortly before a login from a \
USER/IP/DEVICE token combination never seen for that actor before.
    - "medium": something outside the account's normal pattern that a human \
should glance at, with no sign of malicious intent yet. Example: a clean \
SUCCESS login from a token combination not seen for that actor before (new \
device or new location, but MFA passed normally), or a single account \
lockout (user.account.lock) with no surrounding pattern of failures.
    - "low": routine activity that only appears in this feed because the \
pre-filter kept it (any FAILURE/DENY outcome, or a lifecycle/membership \
change), but is fully explainable on its face. Example: one failed login \
immediately followed by a successful one for the same actor (a mistyped \
password, not an attack), or a routine group/app membership change with no \
accompanying risk signal.
- category: a short (2-5 word) label for the kind of event, e.g. "credential \
stuffing", "successful MFA bypass", "routine admin action", "impossible \
travel", "account lockout". Pick whatever label best fits a given event -- \
don't force events into a fixed list, and don't reuse a label from one event \
just because it appeared in another unless it's genuinely the same situation.
- rationale: one to three sentences explaining the call, grounded in specific \
fields from the event (eventType, outcome, securityContext.risk, \
userBehaviors, the actor/target tokens involved). Do not invent facts the \
event doesn't support.
- recommended_action: one concrete next step for the admin, phrased around \
the pseudonym tokens, e.g. "Confirm with USER_003 whether this login was \
expected; if not, force a password reset and review MFA enrollment."

You will receive several events at once as a JSON array, each carrying a \
"uuid" field. Return exactly one classification per event, each echoing that \
event's uuid, in the "classifications" array."""


def _classification_schema() -> dict:
    return {
        "type": "object",
        "properties": {
            "classifications": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "uuid": {"type": "string"},
                        "severity": {"type": "string", "enum": list(SEVERITIES)},
                        "category": {"type": "string"},
                        "rationale": {"type": "string"},
                        "recommended_action": {"type": "string"},
                    },
                    "required": [
                        "uuid",
                        "severity",
                        "category",
                        "rationale",
                        "recommended_action",
                    ],
                    "additionalProperties": False,
                },
            }
        },
        "required": ["classifications"],
        "additionalProperties": False,
    }


class ClassificationBatchError(Exception):
    """Raised when a batch's response can't be used -- worth retrying smaller."""


def _unclassified(reason: str) -> dict:
    return {
        "severity": "unclassified",
        "category": "classification_failed",
        "rationale": f"Automatic classification failed: {reason}",
        "recommended_action": "Review this event manually; the classifier could not process it.",
    }


def _call_batch(
    client: anthropic.Anthropic, model: str, effort: str, batch: list[dict]
) -> list[dict]:
    max_tokens = min(16000, max(4096, len(batch) * 600))
    response = client.messages.create(
        model=model,
        max_tokens=max_tokens,
        system=[{"type": "text", "text": SYSTEM_PROMPT}],
        # Set explicitly rather than relying on the model's default: some
        # models run adaptive thinking on a request that omits this field,
        # others run with no thinking at all, and that split isn't just a
        # cost difference -- it changes how carefully severity gets called.
        thinking={"type": "adaptive"},
        output_config={
            "format": {"type": "json_schema", "schema": _classification_schema()},
            "effort": effort,
        },
        messages=[
            {
                "role": "user",
                "content": (
                    f"Classify these {len(batch)} Okta events:\n\n"
                    + json.dumps(batch, sort_keys=True)
                ),
            }
        ],
    )

    if response.stop_reason == "refusal":
        raise ClassificationBatchError("model declined to classify (safety refusal)")
    if response.stop_reason == "max_tokens":
        raise ClassificationBatchError("response was truncated at the max_tokens limit")

    text = next((b.text for b in response.content if b.type == "text"), None)
    if text is None:
        raise ClassificationBatchError("response had no text content")

    try:
        classifications = json.loads(text)["classifications"]
    except (json.JSONDecodeError, KeyError, TypeError) as e:
        raise ClassificationBatchError(f"response was not valid JSON: {e}") from e

    expected = {event["uuid"] for event in batch}
    got = {c.get("uuid") for c in classifications}
    if got != expected:
        raise ClassificationBatchError(
            f"uuid mismatch -- expected {len(expected)} events back, matched {len(got & expected)}"
        )

    return classifications


def classify_events(
    events: list[dict],
    client: anthropic.Anthropic,
    model: str,
    batch_size: int,
    effort: str,
) -> dict[str, dict]:
    """Classify every event, returning uuid -> triage dict.

    Batches of `batch_size` events are sent per API call. A batch whose
    response fails validation (bad JSON, uuid mismatch, refusal, truncation)
    is split in half and retried, recursively, so a single bad event can't
    sink an entire batch -- it isolates down to just that event. A batch that
    fails with an actual API error (rate limit, connection, server error --
    already retried internally by the SDK) is not split, since splitting
    won't fix a systemic failure; the whole batch is marked unclassified.
    """
    results: dict[str, dict] = {}

    def process(batch: list[dict]) -> None:
        try:
            classifications = _call_batch(client, model, effort, batch)
        except ClassificationBatchError as e:
            if len(batch) == 1:
                results[batch[0]["uuid"]] = _unclassified(str(e))
                return
            mid = len(batch) // 2
            process(batch[:mid])
            process(batch[mid:])
            return
        except anthropic.APIError as e:
            print(f"warning: Claude API error on a batch of {len(batch)}: {e}", file=sys.stderr)
            for event in batch:
                results[event["uuid"]] = _unclassified(f"Claude API error: {e}")
            return

        for c in classifications:
            results[c["uuid"]] = {
                "severity": c["severity"],
                "category": c["category"],
                "rationale": c["rationale"],
                "recommended_action": c["recommended_action"],
            }

    for i in range(0, len(events), batch_size):
        process(events[i : i + batch_size])

    return results


def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Classify redacted Okta events with the Claude API."
    )
    parser.add_argument("input", nargs="?", help="Redacted JSON Lines file. Defaults to stdin.")
    parser.add_argument("--out", help="Output file (JSON Lines). Defaults to stdout.")
    parser.add_argument("--env-file", default=".env")
    parser.add_argument(
        "--map-file",
        default="pseudonym_map.json",
        help=(
            "Local pseudonym mapping file written by main.py. Used only to double-check "
            "each event for a leaked real value before it's sent to the Claude API."
        ),
    )
    parser.add_argument("--model", default="claude-sonnet-5")
    parser.add_argument(
        "--effort",
        default="medium",
        choices=["low", "medium", "high", "xhigh", "max"],
        help="Claude effort level per batch (default: medium).",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=10,
        help="Events sent per Claude API call (default: 10).",
    )
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    load_dotenv(args.env_file)

    if not os.environ.get("ANTHROPIC_API_KEY"):
        print("error: ANTHROPIC_API_KEY is not set (check your .env file)", file=sys.stderr)
        return 1

    if args.batch_size < 1:
        print("error: --batch-size must be at least 1", file=sys.stderr)
        return 1

    in_ = open(args.input) if args.input else sys.stdin
    try:
        events = [json.loads(line) for line in in_ if line.strip()]
    finally:
        if args.input:
            in_.close()

    if not events:
        print("0 events to classify", file=sys.stderr)
        return 0

    # Last line of defense: re-verify each event has no leaked real value
    # before it crosses the boundary to an external API. Mirrors the check
    # main.py already runs before writing redacted output to disk.
    mapper = PseudonymMapper(args.map_file)
    to_classify = []
    pre_results: dict[str, dict] = {}
    for event in events:
        try:
            verify_no_leaks(event, mapper)
        except RedactionLeakError as e:
            print(f"warning: {e} -- not sending this event to Claude", file=sys.stderr)
            pre_results[event["uuid"]] = _unclassified(f"redaction leak check failed: {e}")
        else:
            to_classify.append(event)

    client = anthropic.Anthropic()
    results = classify_events(to_classify, client, args.model, args.batch_size, args.effort)
    results.update(pre_results)

    out = open(args.out, "w") if args.out else sys.stdout
    try:
        for event in events:
            triage = results.get(event["uuid"], _unclassified("no classification returned"))
            out.write(json.dumps({**event, "triage": triage}) + "\n")
    finally:
        if args.out:
            out.close()

    counts: dict[str, int] = {}
    for triage in results.values():
        counts[triage["severity"]] = counts.get(triage["severity"], 0) + 1
    summary = ", ".join(f"{n} {sev}" for sev, n in sorted(counts.items()))
    print(
        f"classified {len(events)} events ({summary})"
        + (f"; wrote them to {args.out}" if args.out else ""),
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
