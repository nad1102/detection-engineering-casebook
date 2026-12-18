# Portfolio summary — detection-engineering-casebook

## Problem

Detection write-ups normally show the rule and the alert. This one shows the
field that was wrong, the threshold that had to change, and the variant that
walks past the rule.

## What I built

- 5 entries, 7 sections each (technique → telemetry → Sigma → KQL/EQL →
  false positives → triage → known gaps)
- 5 Sigma rules, 8 KQL queries (Sentinel translation, **not executed** — all
  measured results come from Elastic), EQL equivalents; linked to the expanded
  20-rule [`soc-detection-lab`](https://github.com/nad1102/soc-detection-lab)
  (10 Windows incl. `R6b` 4698 with **5/25 real lab hits** and 0/20 built-in
  Windows FPs + 10 AWS CloudTrail rules)
- Real IdP: a real Okta Integrator org produced 5 failed `user.session.start` events,
  then successes from Vietnam and Japan (VPN exit); Q8 returned 1 sequence and the
  first-seen-country check flags Japan as new.
- A mapping table for every place the three languages disagree

## How I tested it

Each entry carries measured numbers: 2.109 s vs 637.58 s for the same brute-force
handshake, 48 → 14 alerts after the R2 threshold rewrite, 11 events matched by
the 4104 query, 2 matching Office→shell pairs in public EVTX.

## What happened

- R3 excluded SMB logons and would have missed the most common brute force.
- R2 fired six times per incident; the threshold keeps the query, changes the
  aggregation.
- A 10-minute lockout makes the success look like a 637-second gap.
- Country hard-coding was replaced with per-user New Terms.

## What I can do for you

- Author Sigma rules with proof they fire.
- Port rules across Sigma/KQL/EQL and document the semantic drift.
- Write the known-gaps section most portfolios skip.
- Cut alert volume without deleting the detection.
