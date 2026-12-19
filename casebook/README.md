# Detection Engineering Casebook

Five detections, one per lab scenario. Each entry follows the same seven
sections so the trade-offs are easy to compare across techniques.

Every claim points to something reproducible in the repo: a rule file, a
query, an event ID, or a screenshot.

## Structure (7 fixed sections)

1. Technique and attacker intent: ATT&CK mapping, why an attacker uses it, and what success looks like in logs.
2. Telemetry required: event IDs, tables, and the fields the query actually depends on.
3. Sigma rule: vendor-neutral base selection.
4. KQL implementation: Sentinel translation alongside the Elastic equivalent, noting where they differ. KQL was not run against a Sentinel workspace (no tenant); measured numbers come from Elastic.
5. False positives and handling: realistic noise sources and the tuning choice for each.
6. Triage steps (Tier 1): first 15 minutes of checks and escalation criteria.
7. Known gaps: bypass variants and lab limits written down explicitly.

## Index

| # | Scenario | ATT&CK | Query | Rule | Status |
|---|---|---|---|---|---|
| 01 | Brute force followed by successful logon | T1110.001 | Q1, Q3 | R1, R3 | Validated (2026-12-05) |
| 02 | Suspicious PowerShell | T1059.001 | Q2 | R2 | Validated (2026-12-05) |
| 03 | Anomalous cloud sign-in | T1078.004 | Q8 | R4 | Validated, dataset + fixture (2026-12-05) |
| 04 | Office spawning a child process | T1566.001, T1204.002 | Q7 | R5 | Validated, dataset (2026-12-05) |
| 05 | Scheduled task persistence | T1053.005 | Q6 | Hunting only here; promoted to `R6` + `R6b` in `soc-detection-lab` | Validated (2026-12-05) |

## Status legend

- Draft: rule and query written, not yet run against real events.
- Validated: query matched the simulated attack events and the rule fired (or, for Entry 05, Q6 returned the task-creation events).
- Documented: validated plus screenshots and exported rule/NDJSON artifacts attached.

An entry stays open until it reaches Documented. Draft notes can exist as long
as the status says so.

## Evidence policy

Each scenario reserves five screenshot slots with consistent filenames:

```
screenshots/01-overview.png
screenshots/02-attack-or-log.png
screenshots/03-detection.png
screenshots/04-alert.png
screenshots/05-investigation.png
```

That five-slot set lives in [`soc-detection-lab/screenshots/`](https://github.com/nad1102/soc-detection-lab/tree/main/screenshots).
This repo's `screenshots/` folder holds the R3 and R4 tuning captures referenced
in entries 01 and 03; see [`screenshots/README.md`](../screenshots/README.md)
for provenance.

All data is lab-generated or public telemetry. No production or employer data
appears in this repo, sanitized or otherwise.
