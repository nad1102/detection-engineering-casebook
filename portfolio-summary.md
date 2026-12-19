# Portfolio summary: detection-engineering-casebook

## Overview

Detection write-ups normally show the finished rule and one alert. This repo
keeps the wrong field mapping, the threshold change, and the bypass variants
that showed up during testing.

## Contents

- 5 entries, 7 sections each: technique, telemetry, Sigma, KQL/EQL, false
  positives, triage, and known gaps.
- 5 Sigma rules, 8 KQL queries (Sentinel translation only, not executed; all
  measured results come from Elastic), and EQL equivalents.
- Linked to the expanded 20-rule [`soc-detection-lab`](https://github.com/nad1102/soc-detection-lab)
  (10 Windows rules including `R6b` 4698 with `5/25` real lab hits and `0/20`
  built-in Windows FPs, plus 10 AWS CloudTrail rules).
- Real IdP cross-check: an Okta Integrator org generated 5 failed
  `user.session.start` events, then successes from Vietnam and Japan (VPN exit).
  Q8 returned 1 sequence and the first-seen-country check flagged Japan as new.
- A mapping table covering every difference between Sigma, KQL, and EQL.

## Test numbers

Measured counts across the five entries: `2.109 s` vs `637.58 s` for the same
brute-force sequence (without and with lockout), `48 -> 14` alerts after the
R2 threshold rewrite, `11` events matched by the 4104 query, and `2` matching
Office-to-shell pairs in public EVTX.

## Key lessons

- R3 initially excluded SMB logons and missed the main brute-force path.
- R2 fired six times per incident; moving to a threshold kept the same query
  while changing aggregation.
- A 10-minute lockout pushes the follow-on success out to 637.58 s.
- Static country checks (`country != "VN"`) were replaced with per-user New
  Terms over 30 days.
