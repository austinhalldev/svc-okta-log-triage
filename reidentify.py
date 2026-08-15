"""CLI: reverse pseudonymization by replacing tokens with their real values.

Run this after an external classifier has processed redacted output. It walks
the classified JSON, finds any pseudonym token (e.g. USER_002, IP_005) --
whether in a structured field the redaction step replaced directly, or echoed
inside the classifier's own free-text explanation -- and substitutes a
human-readable real value for it, using the same local mapping file
redact.py wrote.
"""

from __future__ import annotations

import argparse
import json
import re
import sys

from redact import PseudonymMapper

TOKEN_PATTERN = re.compile(r"\b(?:" + "|".join(PseudonymMapper.CATEGORIES) + r")_\d{3}\b")


def _representative_value(category: str, record: dict) -> str:
    """Pick one real value to stand in for a token in reidentified output.

    A record can carry several real fields for the same entity (id,
    alternateId, displayName for a USER); this prefers whichever is most
    human-readable rather than reproducing every field.
    """
    if category == "USER":
        return record.get("displayName") or record.get("alternateId") or record.get("id") or "?"
    if category == "IP":
        return record.get("ip", "?")
    if category == "GEO":
        city, postal = record.get("city"), record.get("postalCode")
        if city and postal:
            return f"{city} {postal}"
        return city or postal or "?"
    if category == "DEVICE":
        return record.get("name") or record.get("id") or record.get("deviceFingerprint") or "?"
    return "?"


def reidentify_text(text: str, mapper: PseudonymMapper) -> str:
    def _replace(match: re.Match) -> str:
        token = match.group(0)
        category = token.split("_", 1)[0]
        record = mapper.reidentify(category, token)
        if record is None:
            return token  # unknown token -- leave as-is rather than guess
        return _representative_value(category, record)

    return TOKEN_PATTERN.sub(_replace, text)


def reidentify_value(value, mapper: PseudonymMapper):
    if isinstance(value, str):
        return reidentify_text(value, mapper)
    if isinstance(value, dict):
        return {k: reidentify_value(v, mapper) for k, v in value.items()}
    if isinstance(value, list):
        return [reidentify_value(v, mapper) for v in value]
    return value


def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Replace pseudonym tokens in classified output with their real values."
    )
    parser.add_argument("input", nargs="?", help="Classified JSON Lines file. Defaults to stdin.")
    parser.add_argument("--out", help="Output file (JSON Lines). Defaults to stdout.")
    parser.add_argument(
        "--map-file",
        default="pseudonym_map.json",
        help="Local pseudonym mapping file written by main.py.",
    )
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    mapper = PseudonymMapper(args.map_file)

    in_ = open(args.input) if args.input else sys.stdin
    out = open(args.out, "w") if args.out else sys.stdout
    try:
        for line in in_:
            line = line.strip()
            if not line:
                continue
            record = json.loads(line)
            out.write(json.dumps(reidentify_value(record, mapper)) + "\n")
    finally:
        if args.input:
            in_.close()
        if args.out:
            out.close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
