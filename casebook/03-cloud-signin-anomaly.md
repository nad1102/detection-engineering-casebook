# 03 — Anomalous cloud sign-in

| | |
|---|---|
| **ATT&CK** | T1078.004 — Valid Accounts: Cloud Accounts |
| **Scenario** | Failed Entra ID sign-ins, then a success from a different country |
| **Rule** | R4 |
| **Query** | Q8 |
| **Sigma** | [`r4_entra_signin_anomaly.yml`](../detections/sigma/r4_entra_signin_anomaly.yml) |
| **Status** | **Validated (dataset)** — 5-event public sample + 250-event fixture, 2026-12-05 |
| **Last updated** | 2026-12-05 |
| **Rule ID** | R4 `c7e2a4d9-6b31-4f58-9a0d-3e5b7c1f8d26` — Elastic **New Terms** (country per user, 30-day history) |
| **Honest label** | Not validated on real Entra telemetry: the lab has no tenant |

---

## 1. Technique and attacker intent

Cloud accounts skip the network perimeter entirely: one valid credential plus a
session token is enough to read mail, reach SharePoint, and pivot into anything
federated. The attacker usually arrives through password guessing, phishing, or
a token stealer — then authenticates "normally".

The interesting signal is rarely a single failure. It is the **pattern around
the success**: many failures, a new country, an unfamiliar application, or a
device the user has never used.

## 2. Telemetry required

| Source | Table | Fields that matter |
|---|---|---|
| Entra ID sign-in logs | `SigninLogs` | `UserPrincipalName`, `ResultType`, `ResultDescription`, `Location`/`LocationDetails`, `IPAddress`, `AppDisplayName`, `ClientAppUsed`, `DeviceDetail`, `RiskLevelDuringSignIn`, `ConditionalAccessStatus` |

Notes:

- `ResultType = 0` means success; everything else is a failure code
  (`50126` bad password, `50053` account locked, `50074` MFA required).
- `Location` is a dynamic object; the country is `Location.countryOrRegion`, not
  the display string.
- Legacy per-user MFA does not populate conditional access fields — record which
  auth method the tenant actually uses, or the rule silently under-reports.

## 3. Sigma rule

`r4_entra_signin_anomaly.yml` selects successful sign-ins carrying a medium or
high sign-in risk. It is intentionally narrow: it describes the "risky success",
while the failure-to-success transition is left to the SIEM correlation in Q8.

Sigma for Azure has no stable field naming across pipelines (some use
`properties.resultType`), so the YAML carries a note to that effect.

## 4. KQL implementation

> Sentinel / Log Analytics translation only — not executed in this lab. The
> measured validation below used the Elastic 8.17 rule, not this KQL.

```kql
// Q8 — failures then success from a country not seen during the failures
let window = 30m;
let failures = SigninLogs
    | where ResultType != 0
    | summarize Fails = count(), LastFail = max(TimeGenerated),
                Countries = make_set(Location, 5)
        by UserPrincipalName
    | where Fails >= 3;
SigninLogs
| where ResultType == 0
| join kind=inner failures on UserPrincipalName
| where TimeGenerated between (LastFail .. LastFail + window)
| where Location !in (Countries)
| project TimeGenerated, UserPrincipalName, Location, IPAddress,
          AppDisplayName, Fails, Countries
```

**Divergence:** this is the one detection in the pack where the Sigma and the
KQL are not the same rule. Sigma expresses "a risky success"; KQL expresses
"a success that follows failures from a new location". Both are correct; they
answer different questions, and the casebook should say so rather than pretend
one is the translation of the other.

## 4.1 Validation record (2026-12-05)

Two sources, deliberately different in quality:

| Source | Events | Result |
|---|---|---|
| `splunk/attack_data` commit `282ddc7` — real Azure AD sign-in telemetry | **5** | 3 × `50074` → 2 × `0` in 2 minutes; Q8 returned 1 chain |
| Synthetic fixture `fixture-signin-2026.12.05` — schema-accurate, labelled | **250** | 5 × `50126` from VN → success from SG; Q8 = 1 chain; R4 fired |

The public sample is real but five events is not a validation set. The fixture
exercises the logic; neither measures false-positive behaviour, and the entry
says so instead of implying production confidence.

Captures: [`r4-newterms-rule-1alert.png`](../screenshots/r4-newterms-rule-1alert.png),
[`r4-public-q8-5events.png`](../screenshots/r4-public-q8-5events.png),
[`r4-public-fixture-1alert.png`](../screenshots/r4-public-fixture-1alert.png).

**Rule redesign (the actual lesson):** the first R4 was
`country != "VN"`. That is unportable — it hard-codes one country and breaks the
day the analyst moves. It was replaced with Elastic **New Terms**:
`Location.countryOrRegion` grouped by `UserPrincipalName` over a 30-day
history. The rule now learns each user's countries instead of assuming them.
The old rule is kept disabled as `R4-old (deprecated)` for comparison.

Elastic: no native Entra connector in this lab. The equivalent is a `sequence`
over `event.category:authentication` if Microsoft 365 logs are ingested through
the Office 365 integration — otherwise this scenario is documented as a dataset
exercise, not a live one.

## 4.2 Real IdP cross-check (Okta, 2026-12-06)

The section above is public telemetry plus a labelled fixture. To test the same
Q8 shape against **real IdP telemetry**, I also ran an Okta Integrator org:

- 5 × `user.session.start` FAILURE `INVALID_CREDENTIALS` (`50126`);
- 2 × SUCCESS (`0`): Vietnam at `02:00:03Z`, then Japan at `02:31:17Z`
  (through a Japan VPN exit, not real travel);
- Q8 returned **1 sequence**;
- first-seen country check: VN baseline, **JP new**.

Data: [`evidence/okta-auth.ndjson`](../evidence/okta-auth.ndjson). It contains
only the two lab users; IP last octet is zeroed and the admin identity is removed.

Limitation: the JP success came from a VPN exit, so it is a real network location
but not a real travel event. The R4 new-country condition is reached; the Kibana
R4 New Terms rule was not re-executed on the Okta index. The Entra fixture/public
sample above remains the rule-execution evidence. Entra Workforce tenant creation
required a paid Azure subscription, which this lab does not have; that is why the
real-IdP check used Okta instead.

## 5. False positives and handling

| Source | Looks like | How to distinguish | Decision |
|---|---|---|---|
| Business travel | success from new country, no failures | no preceding failure burst; calendar/expense context | Close after user confirmation |
| Commercial VPN | country changes daily, same device | `DeviceDetail` stable, known VPN ASN | Allow-list ASN, keep alert |
| Mobile roaming | new country, same account, MFA satisfied | `ClientAppUsed` mobile, known device | Reduce to informational |
| Shared service account | many countries, no MFA | account has no MFA registered | Separate rule: service account anomaly |

Never tune by country alone — that turns the rule off for every travelling
employee.

## 6. Triage steps (Tier 1)

1. Confirm the failure burst: same account, how many, which `ResultType`.
2. Identify the success: IP, country, app, device, MFA result.
3. Ask: is the device known? Is the app one the user normally uses?
4. Check for post-compromise activity: mailbox rules created, new MFA method
   registered, OAuth consent granted, mass file downloads.
5. Decide containment: revoke sessions, reset password, require MFA re-registration.

| Situation | Action | Escalation |
|---|---|---|
| New country, known device, MFA passed | Verify with user | None if confirmed |
| New country + new device + no MFA | **Revoke sessions, reset password** | Tier 2 |
| Failures then success + mailbox rule created | Assume BEC in progress | IR + client notification |
| OAuth app consent from unknown publisher | Revoke consent, audit grants | IR immediately |

## 7. Known gaps

1. **Same-country VPN** — a commercial exit node in the user's own country is
   invisible to a country comparison.
2. **Impossible travel** — no geo-velocity calculation; a fast two-country
   sequence within minutes may not be flagged if both appear as "success".
3. **Token replay** — a stolen refresh token authenticates from the attacker's
   IP but may not produce a failure burst first.
4. **Guest/B2B accounts** — `UserPrincipalName` formats differ
   (`user_domain.com#EXT#@tenant`), breaking joins.
5. **Dataset dependency** — without a live Entra tenant, this entry is validated
   against public sign-in datasets and must be labelled as such in the README.
6. **Sample size** — the public sample has five events. It proves the query
   shape, not the false-positive rate; five events cannot measure noise.
7. **New Terms cold start** — a user with no 30-day history has no baseline, so
   every country is "new". New joiners will generate alerts until the history
   fills; suppression per user is the stopgap.
8. **Country mapping** — any lab mapping from IP to country (or a lookup file)
   must carry `geo_source=lab_lookup`; a private IP has no real geolocation and
   pretending otherwise is fabrication.
