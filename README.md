# detection-engineering-casebook

Five detections, each documented in the same seven sections, with the parts that
did **not** work kept in. Sigma is the source of truth; KQL and EQL are the
translations, and every place where the translation is not exact is written down.

> **Lab simulation / dataset.** Entries 01, 02 and 05 were validated on attacks
> executed in a lab. Entry 03 uses a public sign-in sample plus a synthetic
> fixture. Entry 04 uses public EVTX telemetry of an Office DLL-sideloading case.

## Problem

Most detection write-ups show the rule and the alert. They do not show what was
tried first, which field was wrong, why the threshold is 5 and not 3, or which
variant walks straight past the rule. A reader cannot tell whether the detection
was engineered or guessed.

This casebook exists to make those decisions visible — including the rule that
looked correct and never fired for the scenario it was written for.

## What I built

| # | Entry | ATT&CK | Detection |
|---|---|---|---|
| 01 | [Brute force → successful logon](casebook/01-bruteforce-login-success.md) | T1110.001 | R1 threshold + R3 sequence |
| 02 | [Suspicious PowerShell](casebook/02-powershell-suspicious.md) | T1059.001 | R2 threshold on 4104 |
| 03 | [Anomalous cloud sign-in](casebook/03-cloud-signin-anomaly.md) | T1078.004 | R4 New Terms |
| 04 | [Office spawns a shell](casebook/04-office-child-process.md) | T1566.001 / T1204.002 | R5 query |
| 05 | [Scheduled task persistence](casebook/05-scheduled-task-persistence.md) | T1053.005 | hunting Q6 in casebook; promoted to `R6` + `R6b` in [`soc-detection-lab`](https://github.com/nad1102/soc-detection-lab) |

Each entry has the same seven sections: technique and intent, telemetry, Sigma,
KQL/EQL with measured results, false positives, Tier 1 triage, known gaps.

> **Expansion in the detection lab:** While this casebook preserves the original
> 5-scenario engineering notes, the live rule repository
> ([`soc-detection-lab`](https://github.com/nad1102/soc-detection-lab)) now ships
> **20 rules** (10 Windows + 10 AWS CloudTrail), including **R6b** (Security
> EventID `4698` `TaskContent`), which achieved **5/25 real lab hits** (4 attack
> tasks + 1 deliberate `\LAB_NOISE` task) and **0/20** built-in Windows FPs
> after removing `'http://'` (which false-matched the XML `xmlns` header on
> 25/25 tasks).

Supporting material:

- [`detections/sigma/`](detections/sigma) — the five rules, vendor-neutral
- [`detections/kql/queries.kql`](detections/kql/queries.kql) — Q1–Q8
- [`detections/elastic/rules.eql`](detections/elastic/rules.eql) — EQL equivalents
- [`detections/sigma-kql-eql-mapping.md`](detections/sigma-kql-eql-mapping.md) — where the three languages diverge and why

## How I tested it

Every entry records measured numbers, not estimates:

- 4625 burst of 5 → success **2.109 s** later in a clean run; **637.58 s** when
  Windows lockout policy intervened (10/10/10). Both runs are kept.
- A campaign of 8 incidents produced 68 alerts; R2 was retuned from **48 to 14**
  with a threshold of 3 blocks per host per 5 minutes.
- 4104 script text had to be queried through `message`: the `ScriptBlockText`
  mapping is a keyword with `ignore_above: 1024`.
- R5 was validated positively on `WINWORD.EXE → rundll32.exe` and
  `WINWORD.EXE → cmd.exe`, and negatively on Office → COM surrogate.

Validation standard: a rule is "done" only when the query returns the attack
events before the rule exists.

## What happened

- **R3's success leg only accepted RDP.** SMB brute force — the common case —
  would never have alerted. Fixed to `LogonType in (3,10)` grouped by user and
  source IP.
- **R2 was an alert generator.** Six alerts per incident is how a rule gets
  disabled; the threshold rewrite is documented with before/after counts.
- **A lockout policy hides the takeover.** With a 10-minute lockout, the success
  arrives 637 seconds after the last failure; any window shorter than that
  misses it.
- **Hard-coded country logic does not port.** `country != "VN"` was replaced by
  per-user New Terms with a 30-day baseline.
- **EQL sequence matches are per completing event**: 28 documents for 4
  sequences. Suppression groups them, document counts do not.

## Evidence

Captured in the same Elastic 8.17 lab as the rules. The five-slot per-scenario
set lives in `soc-detection-lab/screenshots/`; the images below are the R3/R4
tuning decisions this casebook refers to.

| Capture | What it shows |
|---|---|
| ![R3 before](screenshots/10-r3-before-4625-1440.png) | **R3 before (Discover).** 38 failed `4625` events on Dec 3; the old type-10-only sequence produced **0** alerts. |
| ![R3 after](screenshots/11-r3-after-4624-lt310-1440.png) | **R3 after (Discover).** 44 successes with `LogonType` 3/10 on Dec 4; the fixed rule produced **4** sequences (next capture). |
| ![R4 baseline](screenshots/12-r4-before-fixture-1440.png) | **R4 baseline (Discover).** 250 fixture docs: 5 × `50126` from VN then success from SG; the baseline used to design New Terms. |
| ![R4 Okta new-country](screenshots/14-r4-after-okta-1440.png) | **R4 new-country cross-check (Okta, Discover).** 5 failures from VN, then success from VN and JP (VPN exit); IPs masked, email `example.com`. R4 condition reached. |
| ![R3 tuning before/after](screenshots/r3-before-after-tuning.png) | **R3 tuning.** Alert volume and rule view while settling on 5 failures per user + IP. |
| ![R3 suppression](screenshots/r3-suppression-15m.png) | **R3 suppression.** Grouped by `TargetUserName`, 15 minutes (Technical Preview). |
| ![R3 LogonType 3/10](screenshots/r3-loggontype3-4seq.png) | **R3 after the fix.** `LogonType in ("3","10")` → 4 sequence alerts, including SMB brute force. |
| ![R4 New Terms rule](screenshots/r4-newterms-rule-1alert.png) | **R4 New Terms.** `UserPrincipalName` + `Location.countryOrRegion`, 30-day history, 1 alert. |
| ![R4 public sample Q8](screenshots/r4-public-q8-5events.png) | **Q8 on the public sample.** 3 × `50074` failures followed by 2 × `0` successes. |
| ![R4 fixture + public](screenshots/r4-public-fixture-1alert.png) | **R4 over both sources.** `fixture-signin-*` and `signin-public-*` in one rule. |

Provenance and capture details: [`screenshots/README.md`](screenshots/README.md).

Real IdP cross-check (Okta, 2026-12-06): [`evidence/okta-auth.ndjson`](evidence/okta-auth.ndjson)
— 5 failed `user.session.start`, then successes from Vietnam and Japan (VPN exit);
Q8 returned **1 sequence**, and the first-seen-country check flags Japan as new
for that user. Japan is a VPN location, not real travel.

## What I can do for you

- Write a Sigma rule and prove it fires, rather than shipping untested YAML.
- Port a detection between Sigma, KQL and EQL and record where the meaning
  changes.
- State what a rule misses, in writing, with the variant that bypasses it.
- Reduce alert volume without deleting the detection.

## Layout

```
casebook/       5 entries + index
detections/     sigma, kql, eql, mapping table
```

## Limitations

- Lab and public datasets only; no production caseload.
- Entry 03's public sample has 5 events; false-positive rate is not measurable.
- Entry 04 is dataset-based; no licensed Office in the lab.
- Alert suppression on EQL rules is a Technical Preview in Elastic 8.17.
