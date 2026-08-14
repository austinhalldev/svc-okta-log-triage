"""Reduces the raw System Log event stream to security-relevant events before classification."""

from __future__ import annotations

from collections.abc import Iterable, Iterator

FAILURE_OUTCOMES = {"FAILURE", "DENY"}

# Okta System Log eventType prefixes covering the domains worth keeping
# regardless of outcome. Downstream classification decides severity from
# there; this stage only trims obviously irrelevant noise.
SECURITY_RELEVANT_PREFIXES = (
    "user.authentication",          # login attempts, SSO, verify, IdP auth
    "user.account.lock",            # lockouts and lockout-threshold events
    "user.account.unlock",          # unlocking a locked account
    "user.mfa",                     # factor enroll/challenge/deny
    "user.lifecycle",               # user activate/deactivate/suspend/delete
    "application.lifecycle",        # app activate/deactivate/create/delete
    "group.lifecycle",
    "policy.lifecycle",
    "user.account.privilege",       # admin role grant/revoke
    "application.user_membership",  # app access grants
    "group.user_membership",        # group access grants
)

# This tool authenticates via client_credentials on every run, which itself
# lands in the System Log as an app.oauth2.token.grant* event. That's our own
# noise, not something to triage, so it's excluded by actor identity rather
# than by type -- other apps' token grants are still kept.
SELF_NOISE_PREFIX = "app.oauth2.token.grant"


def _is_own_token_grant(event: dict, client_id: str) -> bool:
    if not event.get("eventType", "").startswith(SELF_NOISE_PREFIX):
        return False
    actor = event.get("actor") or {}
    return client_id in (actor.get("id"), actor.get("alternateId"))


def is_security_relevant(event: dict, client_id: str) -> bool:
    if _is_own_token_grant(event, client_id):
        return False

    outcome = (event.get("outcome") or {}).get("result")
    if outcome in FAILURE_OUTCOMES:
        return True

    return event.get("eventType", "").startswith(SECURITY_RELEVANT_PREFIXES)


def prefilter(events: Iterable[dict], client_id: str) -> Iterator[dict]:
    for event in events:
        if is_security_relevant(event, client_id):
            yield event
