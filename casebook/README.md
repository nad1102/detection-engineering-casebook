# Detection Engineering Casebook

Five detections, one per lab scenario. Each entry follows the same seven
sections so the reasoning is comparable across techniques.

This document is written for a reader who has never seen the lab: every claim
must point at something reproducible (a rule file, a query, an event ID, or a
screenshot).

## Structure (7 sections, fixed)

1. **Technique and attacker intent** — what ATT&CK technique, why an attacker uses it, what success looks like.
2. **Telemetry required** — event IDs, tables, the exact fields the detection depends on.
3. **Sigma rule** — the vendor-neutral source of truth.
4. **KQL implementation** — the Sentinel query as translated from Sigma, plus the Elastic equivalent and where they diverge. The KQL was not executed against a Sentinel workspace (no tenant); the measured results in each entry come from Elastic.
5. **False positives and handling** — realistic noise sources and the tuning decision for each.
6. **Triage steps (Tier 1)** — what an analyst does in the first 15 minutes, and when to escalate.
7. **Known gaps** — variants that bypass the rule, stated plainly.

## Index

| # | Scenario | ATT&CK | Query | Rule | Status |
|---|---|---|---|---|---|
| 01 | Brute force followed by successful logon | T1110.001 | Q1, Q3 | R1, R3 | **Validated** — 2026-12-05 |
| 02 | Suspicious PowerShell | T1059.001 | Q2 | R2 | **Validated** — 2026-12-05 |
| 03 | Anomalous cloud sign-in | T1078.004 | Q8 | R4 | **Validated (dataset + fixture)** — 2026-12-05 |
| 04 | Office spawning a child process | T1566.001, T1204.002 | Q7 | R5 | **Validated (dataset)** — 2026-12-05 |
| 05 | Scheduled task persistence | T1053.005 | Q6 | — (hunting only) | **Validated** — 2026-12-05 |

## Status legend

- **Draft** — rule and query written, not executed against real events.
- **Validated** — query returned the simulated attack events; rule produced an alert.
- **Documented** — validated plus screenshots and ARM/NDJSON export attached.

A casebook entry is not "done" until it reaches **Documented**. Draft text is
allowed to exist, but the repository must say so.

## Evidence policy

Every entry reserves five screenshots, named identically across scenarios:

```
screenshots/01-overview.png
screenshots/02-attack-or-log.png
screenshots/03-detection.png
screenshots/04-alert.png
screenshots/05-investigation.png
```

The five-slot set lives in the detection lab repository
(`soc-detection-lab/screenshots/`). This repository's `screenshots/` folder keeps
the R3/R4 tuning captures that support the decisions in entries 01 and 03; see
[`screenshots/README.md`](../screenshots/README.md) for provenance.

All data is lab-generated. No production or employer data is used anywhere in
this repository, including "sanitised" excerpts.
