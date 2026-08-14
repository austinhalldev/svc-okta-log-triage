# svc-okta-log-triage

A tool to automatically pull Okta event logs and output a pre filtered subset of security related events

## The problem

An Okta tenant of any size generates thousands of events a day. Most are mundane or unimportant, but some are worth attention. Sifting through them can be time consuming, especially for admins not well versed in the exact syntax or filter rules the Okta GUI provides. The result is an org that reacts to incidents rather than catching them before they become a problem.

## What it does

This tool authenticates to the Okta management API as a scoped service application, pages through the System Log, and uses a pre filter to discard unimportant events while keeping security relevant ones. It outputs the filtered events as a `.jsonl` file, ready for classification. In my sandbox, it took 352 raw events in a 24 hour window and filtered them down to 149.

## Intended user

An IT or IAM team that manages their org’s Okta tenant without a dedicated security operations team. Big enough that manual review isn’t practical, but small enough that logs are not already constantly monitored.

## Authentication

The tool authenticates as an Okta API Service App with OAuth 2.0 and a private key rather than SSWS, so the token doesn’t inherit the permissions of the admin who created it. SSWS tokens made by super admins effectively become a super admin credential sitting in an env file, and there’s no way to scope it down after the fact. A service app can be limited on its own, regardless of who set it up.

Scope and role are both required. The scope limits what the credential can be used for, and the role limits what the app’s identity can reach in your tenant. This creates an overlap of the two, giving effective permission. So the scope can only narrow what the role already allows, and not add to it. Granting scope but not role will result in successful token creation, but then 403 when it requests the logs. It can be confusing since the auth seems to work.

## Filtering

The raw System Log in Okta is littered with events that don’t matter for who this tool is intended for. The pre filter cuts through the majority of the noise using three rules.

An allowlist of event type prefixes rather than exact matches, so any new variants Okta may introduce in the future are still picked up.

Any event with a FAILURE or DENY outcome, regardless of type. An allowlist only catches what you thought of ahead of time, and this will catch what you didn’t. Seven events in my sandbox were kept because of this rule.

An exclusion of the tool’s own authentication events, matched by client ID rather than event type. The tool authenticates every run, which generates OAuth token grants, so while dropping the whole event type would be simpler, it would have also excluded other apps’ token grants. Only 2 of 13 events in my sandbox were from this tool.

## Setup

### Prerequisites

- Python 3.10 or later
- An Okta tenant where you can create an API Services app

### Okta Configuration

1. Applications > Create App Integration > API Services. Name it `svc-okta-log-triage`.
1. On the **General Tab**, set client authentication to **Public Key/Private Key** and generate a keypair. Save the private key, as it is only shown once. Note the key ID (`kid`) shown in the public keys table that pops up.
1. On the **Okta API Scopes** tab, grant `okta.logs.read`, nothing else.
1. On the **Admin Roles** tab, assign **Report Administrator**.

Leave the org level "Public client app admins" setting disabled so it doesn't skip role assignment.

### Local Configuration

Save the private key JWK as `private_key.json` in the project root, then copy `.env.example` to `.env` and fill in:

```
OKTA_ORG_URL=https://your-org.okta.com
OKTA_CLIENT_ID=your-client-id
OKTA_KEY_ID=your-key-id
OKTA_PRIVATE_KEY_PATH=./private_key.json
```

`OKTA_ORG_URL` is the tenant hostname, not the `-admin` console host, and takes no trailing slash. Both `.env` and `private_key.json` are gitignored and must stay that way.

### Install and Run

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

python main.py --since 2026-08-13T00:00:00.000Z --out logs.jsonl
```

Output is one JSON event per line. The run reports how many events were retained out of the raw total.

### Dev Container

A `.devcontainer/` configuration is included for a reproducible environment with Python and tooling preinstalled. It works with any Dev Containers compatible editor, or with the devcontainer CLI:

```bash
devcontainer up --workspace-folder .
devcontainer exec --workspace-folder . bash
```

Podman users need `--docker-path podman` on both commands.

## Limitations

This tool is a working reference, not the end all be all. Everything functions, but specific event types and thresholds will need to be changed to meet your own environment's requirements.

The allowlist was hand built (Located in `SECURITY_RELEVANT_PREFIXES`) and only covers Okta's core event families. Tenants running ThreatInsight or Identity Threat Protection produce event types this tool doesn't cover, and will be missed. The FAILURE/DENY rule also misses them due to a successful block recording a SUCCESS outcome.

The prefixes and exclusions live in code. Moving them into a config file would make the filter easier to tune without editing a module.

Every run is independent. Nothing is stored, so there's no pattern detection or repeated failure alerting. May be added later, but for now something to keep in mind.

Lastly, this is a personal project only tested in a dev/sandbox environment. A real tenant could have thousands of users and integrations, so the volume and variety of events will look nothing like what this was tuned against.
