# svc-okta-log-triage

A tool to automatically pull Okta event logs and output a pre filtered subset of security related events

Design and governance decisions, including what was declined and why, can be found at [docs/decisions.md](docs/decisions.md)

A follow-on project, [svc-okta-identity-mcp](https://github.com/austinhalldev/svc-okta-identity-mcp), applies the same approach to a different question: not what data may cross a boundary, but what an AI agent is permitted to do.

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

## Redaction

Each entity (user, IP, device, etc.) gets its own persistent token, and is stored in `pseudonym_map.json`. I.e. `USER_004` will always be the same user across runs. This is what allows patterns to show up over time. Geolocation is also handled the same way. Country and State stay unredacted since they are broad, but city and postal code are redacted. This is so you can focus on if the location changed rather than the tool flagging location if it only slightly differs.

While this means the mapping file links back to real user info, it is concentrated in a file that stays local and gitignored.

## Verification Pass

`verify_no_leaks()` runs after the redaction but before any data is actually sent. It scans every string in the event for any real value from the mapping file, plus anything matching an email or IP pattern and erroring and stopping rather than continuing if something is found. In testing, I caught five issues, including a user ID that was duplicated into OAuth debug data and identifiers embedded in free form fields and admin URLs. None of them were visible from reviewing the field list.

## Classification

`classify.py` reads the redacted events and sends them to the Claude API in batches of ten, asking for a severity rating, a category label, a rationale citing specific fields from the event, and a recommended action.

It is run separately from the main tool since this data is going to a third party, so it's been made a deliberate step rather than occurring automatically during a log pull. It also means an API failure and an Okta failure don't take each other down, and you can retune the classification to meet your specific needs.

If a batch fails, it splits in half and retries, continuing until the bad event is isolated so that the entire batch isn't compromised. Anything that still fails is marked as `unclassified` with a reason, so the output has the same number of lines as the input and no events are lost/skipped.

## Digest

`digest.py` turns the classified output into a markdown report. It starts with a count of events at each severity, then groups by actor (User, Okta.system, etc.) and orders the groups in descending severity. The grouping is the part that matters. Severity counts alone tell you how many things are wrong but not if they are related. Grouped by actor, it reads as one story:

```
20:24:32  MEDIUM  failed login attempt (VERIFICATION_ERROR)
20:25:12  CRITICAL  anomalous successful login
20:25:39  CRITICAL  new MFA enrollment post-takeover (SIGNED_NONCE)
20:25:39  CRITICAL  new MFA enrollment post-takeover (OKTA_VERIFY_PUSH)
20:25:39  CRITICAL  new MFA enrollment post-takeover (OKTA_SOFT_TOKEN)
20:25:43  CRITICAL  identity verification during compromised session
20:25:44  HIGH  SSO access during compromised session
```

That's an example of an account takeover and the attacker entrenching afterwards. Reset the weak factor, add durable ones, then move into the apps. Classification rates each event on its own, so it caught the moment of entry but had no way to group them together.

This is grouping rather than correlation. It puts one actor's events side by side, it doesn't decide where an incident starts or stops, and wouldn't connect an attack spread across multiple accounts.

## Model Selection

I ran the same 149 events through Opus 5, Sonnet 4.6, and Sonnet 5 to compare cost against accuracy.

Opus 5 cost $2.07 and flagged the takeover chain as critical. Sonnet 4.6 came in at $0.91 but rated the same takeover as high instead, defeating the purpose of the tool. I thought that the cheaper model wasn't able to make the correct judgement.

However, Sonnet 4.6 runs adaptive thinking off by default compared to Opus 5 having it on by default, so the comparison wasn't exactly apples to apples. Running on Sonnet 5, which has the adaptive thinking on by default compared to 4.6, caught the incident as critical with a cost of $1.42, about 33% cheaper than Opus.

Sonnet 5 did flag 9 events as critical rather than 1 however, even though they all sat within the same two incident chains that Opus flagged. I would recommend running your own model testing with the reasoning turned on and run against a control set of events that you know how you would classify it yourself.

Sonnet 5 is currently set as the default, but can be overridden at `--model`.

## Setup

### Prerequisites

- Python 3.10 or later
- An Okta tenant where you can create an API Services app
- An Anthropic API Key for the classification step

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
ANTHROPIC_API_KEY=your-anthropic-key
```

`OKTA_ORG_URL` is the tenant hostname, not the `-admin` console host, and takes no trailing slash. `.env`, `pseudonym_map.json`, and `private_key.json` are gitignored and must stay that way.

### Install and Run

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# pull, filter, pseudonymize, verify
python main.py --since 2026-08-13T00:00:00.000Z --out redacted.jsonl

# classify (this is the step that sends data to the third party)
python classify.py redacted.jsonl --out classified.jsonl

# build the digest
python digest.py classified.jsonl --out digest.md

# optionally map tokens back to real identities, locally
python reidentify.py classified.jsonl --out classified_readable.jsonl
```
Run any of these with `--help` for the full set of options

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

**Filtering.** The allowlist was hand built (Located in `SECURITY_RELEVANT_PREFIXES`) and only covers Okta's core event families. Tenants running ThreatInsight or Identity Threat Protection produce event types this tool doesn't cover, and will be missed. The FAILURE/DENY rule also misses them due to a successful block recording a SUCCESS outcome. The prefixes and exclusions live in code. Moving them into a config file would make the filter easier to tune without editing a module.

**Classification quality is unmeasured.** The model comparison was not done with controlled data and only ran to see how the models classified the test dataset. As mentioned, it is recommended to run a comparison with already evaluated data.

**Category labels are inconsistent.** Letting the AI make its own labels gives better coverage than a fixed list, but identical events could be named differently. "New authenticator enrollment" and "new MFA factor enrolled" turned out to be the same thing. Counting and grouping need normalizing after the fact.

**System actors appear as actors.** Okta's own system principal isn't a user, so is not pseudonymized, and shows in the digest as its own section.

**Memory bound.** Identity resolution buffers every event before writing anything, because a person's identity can be unresolved in one event and resolved in a later one. That works at the small scale of my sandbox but not for larger scale orgs.

**Classification costs money per run.** Roughly $1.42 for 149 events with Sonnet 5. Volume is directly related to cost, which is partly why the pre filter runs first.

**Nothing is stored between runs** except for the pseudonym mapping, so there's no pattern detection across days.

Lastly, this is a personal project only tested in a dev/sandbox environment. A real tenant could have thousands of users and integrations, so the volume and variety of events will look nothing like what this was tuned against.
