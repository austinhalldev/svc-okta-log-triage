"""CLI: authenticate to Okta as an API Services app and pull System Log events."""

from __future__ import annotations

import argparse
import json
import sys

import auth
import logs as okta_logs
import prefilter
from config import load_config
from dpop import DPoPKey
from redact import PseudonymMapper, redact_event, resolve_identities, verify_no_leaks


def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Pull Okta System Log events using an API Services app.")
    parser.add_argument("--since", help="ISO-8601 start time, e.g. 2026-08-01T00:00:00.000Z")
    parser.add_argument("--until", help="ISO-8601 end time")
    parser.add_argument("--filter", dest="filter_expr", help="Okta SCIM filter expression")
    parser.add_argument("--q", dest="query", help="Free-text search query")
    parser.add_argument("--sort-order", choices=["ASCENDING", "DESCENDING"], default="ASCENDING")
    parser.add_argument("--limit", type=int, default=1000, help="Page size, max 1000")
    parser.add_argument("--out", help="Output file (JSON Lines). Defaults to stdout.")
    parser.add_argument("--env-file", default=".env")
    parser.add_argument(
        "--map-file",
        default="pseudonym_map.json",
        help="Local pseudonym mapping file, created/reused across runs so output can be re-identified later.",
    )
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    config = load_config(args.env_file)
    dpop_key = DPoPKey()
    token, token_type = auth.get_access_token(config, dpop_key)

    raw_count = 0
    relevant_events = []
    for event in okta_logs.fetch_logs(
        config.org_url,
        token,
        dpop_key,
        token_type=token_type,
        since=args.since,
        until=args.until,
        filter_expr=args.filter_expr,
        query=args.query,
        sort_order=args.sort_order,
        limit=args.limit,
    ):
        raw_count += 1
        if prefilter.is_security_relevant(event, config.client_id):
            relevant_events.append(event)

    mapper = PseudonymMapper(args.map_file)
    # Resolve identities across the whole batch before writing anything -- see
    # resolve_identities' docstring for why this can't be folded into a single
    # streaming pass.
    resolve_identities(relevant_events, mapper)

    out = open(args.out, "w") if args.out else sys.stdout
    try:
        for event in relevant_events:
            redacted = redact_event(event, mapper)
            verify_no_leaks(redacted, mapper)
            out.write(json.dumps(redacted) + "\n")
    finally:
        if args.out:
            out.close()
        mapper.save()

    print(
        f"{len(relevant_events)} of {raw_count} events were security-relevant"
        + (f"; wrote them to {args.out}" if args.out else ""),
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
