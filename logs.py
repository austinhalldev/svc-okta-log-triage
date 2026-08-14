"""Paginated retrieval of Okta System Log events from /api/v1/logs."""

from __future__ import annotations

import time
from collections.abc import Iterator

import requests

from dpop import DPoPKey


def fetch_logs(
    org_url: str,
    access_token: str,
    dpop_key: DPoPKey,
    token_type: str = "DPoP",
    since: str | None = None,
    until: str | None = None,
    filter_expr: str | None = None,
    query: str | None = None,
    sort_order: str = "ASCENDING",
    limit: int = 1000,
    session: requests.Session | None = None,
) -> Iterator[dict]:
    """Yields System Log events, following the Link: rel="next" cursor until a page is empty."""
    session = session or requests.Session()

    params = {"limit": limit, "sortOrder": sort_order}
    if since:
        params["since"] = since
    if until:
        params["until"] = until
    if filter_expr:
        params["filter"] = filter_expr
    if query:
        params["q"] = query

    url = f"{org_url}/api/v1/logs"
    nonce = None

    while url:
        headers = {
            "Accept": "application/json",
            "Authorization": f"{token_type} {access_token}",
            "DPoP": dpop_key.proof(
                "GET", url, access_token=access_token, nonce=nonce
            ),
        }
        resp = session.get(url, params=params, headers=headers, timeout=30)
        params = None  # the 'next' link already encodes all query params

        if resp.status_code == 400:
            try:
                error = resp.json().get("error")
            except ValueError:
                error = None
            if error == "use_dpop_nonce":
                nonce = resp.headers.get("DPoP-Nonce")
                continue

        if resp.status_code == 429:
            reset_at = float(resp.headers.get("X-Rate-Limit-Reset", time.time() + 60))
            time.sleep(max(reset_at - time.time(), 1))
            continue

        resp.raise_for_status()
        events = resp.json()
        if not events:
            break

        yield from events

        url = resp.links.get("next", {}).get("url")
