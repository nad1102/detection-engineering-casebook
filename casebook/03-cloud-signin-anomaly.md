# 03: Anomalous cloud sign-in

| | |
|---|---|
| **ATT&CK** | T1078.004 (Valid Accounts: Cloud Accounts) |
| **Scenario** | Failed Entra ID sign-ins, then a success from a different country |
| **Rule** | R4 |
| **Query** | Q8 |
| **Sigma** | [`r4_entra_signin_anomaly.yml`](../detections/sigma/r4_entra_signin_anomaly.yml) |
| **Status** | Validated on dataset (5-event public sample + 250-event fixture, 2026-12-05) |
| **Last updated** | 2026-12-05 |
| **Rule ID** | R4 `c7e2a4d9-6b31-4f58-9a0d-3e5b7c1f8d26` (Elastic New Terms: country per user, 30-day history) |
| **Scope note** | Not run on real Entra telemetry (no tenant in the lab) |

---

## 1. Technique and attacker intent

Cloud accounts bypass the network perimeter: one valid credential and a session
token can expose email, SharePoint, and federated apps. Attackers usually get in
via password guessing, phishing, or token theft and then authenticate normally.

A single failure rarely matters. The useful signal is the context around the
success: prior failures, a new country, an unfamiliar app, or an unknown device.

## 2. Telemetry required

| Source | Table | Fields that matter |
|---|---|---|
| Entra ID sign-in logs | `SigninLogs` | `UserPrincipalName`, `ResultType`, `ResultDescription`, `Location`/`LocationDetails`, `IPAddress`, `AppDisplayName`, `ClientAppUsed`, `DeviceDetail`, `RiskLevelDuringSignIn`, `ConditionalAccessStatus` |

Notes:

- `ResultType = 0` means success; everything else is a failure code (`50126` bad
  password, `50053` account locked, `50074` MFA required).
- `Location` is a dynamic object; the country code is
  `Location.countryOrRegion`, not the display string.
- Legacy per-user MFA leaves conditional access fields blank. Record which auth
  method the tenant uses so rules do not silently under-report.

## 3. Sigma rule

`r4_entra_signin_anomaly.yml` selects successful sign-ins with medium or high
sign-in risk. It only defines the risky success; the failure-to-success
transition stays in the SIEM correlation (Q8).

Because Entra field names vary across Sigma pipelines (some use
`properties.resultType`), the YAML notes that assumption directly.

## 4. KQL implementation

> Sentinel / Log Analytics translation only, not executed in this lab. The
> measured results below come from the Elastic 8.17 rule.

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

**Divergence:** here the Sigma rule and the KQL query are genuinely different
detections. Sigma matches a risky success; KQL matches a success after failures
from a new location. Both are useful, so I noted the mismatch instead of
treating Q8 as a direct translation.

## 4.1 Validation record (2026-12-05)

Two sources with different quality levels:

| Source | Events | Result |
|---|---|---|
| `splunk/attack_data` commit `282ddc7` (real Azure AD sign-in telemetry) | **5** | 3 x `50074` -> 2 x `0` in 2 minutes; Q8 returned 1 chain |
| Synthetic fixture `fixture-signin-2026.12.05` (schema-accurate, labeled) | **250** | 5 x `50126` from VN -> success from SG; Q8 = 1 chain; R4 fired |

Five real events are enough to verify query syntax, not false-positive
behavior. Neither source measures production noise.

Captures: [`r4-newterms-rule-1alert.png`](../screenshots/r4-newterms-rule-1alert.png),
[`r4-public-q8-5events.png`](../screenshots/r4-public-q8-5events.png),
[`r4-public-fixture-1alert.png`](../screenshots/r4-public-fixture-1alert.png).

My first R4 draft just checked `country != "VN"`, which is too brittle for any
org with users outside one country. I replaced it with an Elastic New Terms rule
on `Location.countryOrRegion` grouped by `UserPrincipalName` over a 30-day
lookback, so each user has their own baseline. The old rule stays disabled as
`R4-old (deprecated)` for reference.

Elastic has no native Entra connector in this lab. If Microsoft 365 logs come in
via the Office 365 integration, a `sequence` over `event.category:authentication`
is the closest equivalent; otherwise this stays a dataset exercise.

## 4.2 Real IdP cross-check (Okta, 2026-12-06)

To check the same Q8 pattern against live IdP logs, I also ran a test in an
Okta Integrator org:

- 5 x `user.session.start` FAILURE `INVALID_CREDENTIALS` (`50126`);
- 2 x SUCCESS (`0`): Vietnam at `02:00:03Z`, then Japan at `02:31:17Z` (via a
  Japan VPN exit, not physical travel);
- Q8 returned **1 sequence**;
- first-seen-country check: VN baseline, **JP new**.

Data: [`evidence/okta-auth.ndjson`](../evidence/okta-auth.ndjson). Only the two
lab users are included, with the last IP octet zeroed and admin identity
removed.

Limitation: Japan was a VPN exit rather than real travel, and the Kibana R4 New
Terms rule was not re-run on the Okta index. The Entra fixture/public sample
above remains the rule-execution evidence. Creating an Entra Workforce tenant
requires a paid Azure subscription, which is why Okta was used for the live
IdP check.

## 5. False positives and handling

| Source | Looks like | How to distinguish | Decision |
|---|---|---|---|
| Business travel | success from new country, no failures | no preceding failure burst; calendar/expense context | Close after user confirmation |
| Commercial VPN | country changes daily, same device | `DeviceDetail` stable, known VPN ASN | Allow-list ASN, keep alert |
| Mobile roaming | new country, same account, MFA satisfied | `ClientAppUsed` mobile, known device | Reduce to informational |
| Shared service account | many countries, no MFA | account has no MFA registered | Separate rule: service account anomaly |

Do not exclude countries globally, or traveling employees will stop generating
signal.

## 6. Triage steps (Tier 1)

1. Confirm the failure burst: same account, count, and `ResultType` codes.
2. Inspect the success: IP, country, app, device, and MFA status.
3. Check whether the device and app match the user's normal pattern.
4. Look for post-compromise actions: mailbox rules, new MFA methods, OAuth
   consent grants, or bulk downloads.
5. Contain if needed: revoke sessions, reset password, force MFA
   re-registration.

| Situation | Action | Escalation |
|---|---|---|
| New country, known device, MFA passed | Verify with user | None if confirmed |
| New country + new device + no MFA | **Revoke sessions, reset password** | Tier 2 |
| Failures then success + mailbox rule created | Assume BEC in progress | IR + client notification |
| OAuth app consent from unknown publisher | Revoke consent, audit grants | IR immediately |

## 7. Known gaps

| Gap | Why it matters |
|---|---|
| Same-country VPN | An exit node in the user's home country passes a country check. |
| Impossible travel | No geo-velocity calculation, so two fast successes from different countries can slip through. |
| Token replay | A stolen refresh token often skips the failed-login phase completely. |
| Guest / B2B UPNs | `user_domain.com#EXT#@tenant` formats break simple joins. |
| Dataset dependency | No live Entra tenant, so validation uses public/fixture data and is labeled that way. |
| Small public sample | Five real events verify query shape, not false-positive rates. |
| Cold start | New users without 30 days of history trigger on every country until a baseline builds; per-user suppression is the stopgap. |
| Geo lookup accuracy | Any lab IP-to-country lookup must carry `geo_source=lab_lookup`; private IPs have no real geolocation. |
