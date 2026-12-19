# detection-engineering-casebook

Five Windows and cloud detections, each written up in the same seven sections
with the failed drafts kept alongside the working ones. Sigma holds the base
selection; KQL and EQL hold the translations and any platform differences.

> **Lab simulation / dataset.** Entries 01, 02, and 05 ran against lab attacks.
> Entry 03 uses a public sign-in sample plus a synthetic fixture (and a later
> Okta cross-check). Entry 04 uses public EVTX telemetry from an Office DLL
> sideloading case.

## Casebook index

| # | Entry | ATT&CK | Detection |
|---|---|---|---|
| 01 | [Brute force -> successful logon](casebook/01-bruteforce-login-success.md) | T1110.001 | R1 threshold + R3 sequence |
| 02 | [Suspicious PowerShell](casebook/02-powershell-suspicious.md) | T1059.001 | R2 threshold on 4104 |
| 03 | [Anomalous cloud sign-in](casebook/03-cloud-signin-anomaly.md) | T1078.004 | R4 New Terms |
| 04 | [Office spawns a shell](casebook/04-office-child-process.md) | T1566.001 / T1204.002 | R5 query |
| 05 | [Scheduled task persistence](casebook/05-scheduled-task-persistence.md) | T1053.005 | Q6 hunting here; later promoted to `R6` + `R6b` in [`soc-detection-lab`](https://github.com/nad1102/soc-detection-lab) |

Every entry uses the same seven sections: technique and intent, telemetry,
Sigma, KQL/EQL with measured results, false positives, Tier 1 triage, and known
gaps.

Supporting files:

- [`detections/sigma/`](detections/sigma): the five vendor-neutral rules
- [`detections/kql/queries.kql`](detections/kql/queries.kql): Q1-Q8
- [`detections/elastic/rules.eql`](detections/elastic/rules.eql): EQL equivalents
- [`detections/sigma-kql-eql-mapping.md`](detections/sigma-kql-eql-mapping.md): platform differences between Sigma, KQL, and EQL

## Why write it this way

Most detection write-ups show the finished rule and one alert screenshot. They
skip the first draft that missed, the field that turned out to be truncated, or
why a threshold is 5 instead of 3. I kept those decisions in each entry so a
reviewer can trace how the rule actually came together.

> **Relationship to `soc-detection-lab`:** This repo keeps the original
> 5-scenario engineering notes intact. The companion lab repo
> ([`soc-detection-lab`](https://github.com/nad1102/soc-detection-lab)) now
> holds **20 rules** (10 Windows + 10 AWS CloudTrail), including **R6b** on
> Security EventID `4698` `TaskContent` (`5/25` real lab hits: 4 attack tasks +
> 1 `\LAB_NOISE` task, and `0/20` built-in Windows FPs after removing `'http://'`
> which matched XML `xmlns` headers on 25/25 tasks).

## How I tested it

Every entry records measured counts rather than estimates:

- 4625 burst of 5 followed by 4624 success: **2.109 s** later in a clean run,
  and **637.58 s** later when Windows 10/10/10 lockout kicked in. Both runs are
  documented.
- An 8-incident campaign produced 68 alerts before tuning. Changing R2 to a
  threshold of 3 blocks per host per 5 minutes dropped R2 from **48 to 14**.
- PowerShell 4104 text had to be queried through `message` because
  `ScriptBlockText` is mapped as a keyword with `ignore_above: 1024`.
- R5 was checked positively on `WINWORD.EXE -> rundll32.exe` and
  `WINWORD.EXE -> cmd.exe`, and negatively on Office -> COM surrogate.

I treated a rule as ready only after the underlying query returned the attack
events on its own.

## Key findings

- **R3 originally matched only RDP.** SMB brute force would have produced zero
  alerts. Fixed to `LogonType in (3,10)` grouped by user and source IP.
- **R2 was too noisy per event.** Six alerts per incident burns out triage
  quickly, so I rewrote it as a threshold rule and kept the before/after counts.
- **Lockout shifts the takeover timestamp.** Under a 10-minute lockout, the
  4624 success landed 637.58 s after the last failure; a shorter window drops it.
- **Static country checks do not generalize.** `country != "VN"` was replaced
  with per-user New Terms over a 30-day baseline.
- **EQL sequences emit per completing event:** 28 documents for 4 sequences.
  Suppression groups them in the UI, while raw document counts stay inflated.

## Evidence

Captured in the same Elastic 8.17 lab as the rules. The five-slot per-scenario
set lives in `soc-detection-lab/screenshots/`; the images below document the
R3 and R4 tuning choices discussed here.

| Capture | What it shows |
|---|---|
| ![R3 before](screenshots/10-r3-before-4625-1440.png) | **R3 before (Discover).** 38 failed `4625` events on Dec 3; the old type-10-only sequence produced **0** alerts. |
| ![R3 after](screenshots/11-r3-after-4624-lt310-1440.png) | **R3 after (Discover).** 44 successes with `LogonType` 3/10 on Dec 4; the fixed rule produced **4** sequences (next capture). |
| ![R4 baseline](screenshots/12-r4-before-fixture-1440.png) | **R4 baseline (Discover).** 250 fixture docs: 5 x `50126` from VN then success from SG; the baseline used to design New Terms. |
| ![R4 Okta new-country](screenshots/14-r4-after-okta-1440.png) | **R4 new-country cross-check (Okta, Discover).** 5 failures from VN, then success from VN and JP (VPN exit); IPs masked, email `example.com`. R4 condition reached. |
| ![R3 tuning before/after](screenshots/r3-before-after-tuning.png) | **R3 tuning.** Alert volume and rule view while settling on 5 failures per user + IP. |
| ![R3 suppression](screenshots/r3-suppression-15m.png) | **R3 suppression.** Grouped by `TargetUserName`, 15 minutes (Technical Preview). |
| ![R3 LogonType 3/10](screenshots/r3-loggontype3-4seq.png) | **R3 after the fix.** `LogonType in ("3","10")` -> 4 sequence alerts, including SMB brute force. |
| ![R4 New Terms rule](screenshots/r4-newterms-rule-1alert.png) | **R4 New Terms.** `UserPrincipalName` + `Location.countryOrRegion`, 30-day history, 1 alert. |
| ![R4 public sample Q8](screenshots/r4-public-q8-5events.png) | **Q8 on the public sample.** 3 x `50074` failures followed by 2 x `0` successes. |
| ![R4 fixture + public](screenshots/r4-public-fixture-1alert.png) | **R4 over both sources.** `fixture-signin-*` and `signin-public-*` in one rule. |

Provenance and capture details: [`screenshots/README.md`](screenshots/README.md).

Real IdP cross-check (Okta, 2026-12-06): [`evidence/okta-auth.ndjson`](evidence/okta-auth.ndjson)
captures 5 failed `user.session.start` events followed by successes from
Vietnam and Japan (VPN exit). Q8 returned **1 sequence**, and the
first-seen-country check flagged Japan as new for that user. Japan came from a
VPN exit, not real travel.

## Layout

```
casebook/       5 entries + index
detections/     sigma, kql, eql, mapping table
```

## Limitations

- Lab and public datasets only; no production caseload.
- Entry 03's public sample has 5 events, so false-positive rate is not measurable.
- Entry 04 is dataset-based because there is no licensed Office in the lab.
- Alert suppression on EQL rules is Technical Preview in Elastic 8.17.
