# Screenshots — provenance

All captures are from Kibana 8.17 against the local lab indices
(`winlogbeat-*`, `fixture-signin-*`, `signin-public-*`). Nothing is mocked or
redrawn. Two files (`r3-before-after-tuning.png`, `r3-suppression-15m.png`) are
side-by-side captures of two Kibana windows produced during the 2026-12-03 tuning
session; the rest are single windows.

| File | Source | What it shows |
|---|---|---|
| `r3-before-after-tuning.png` | tuning session, 2026-12-03 | R3 alert volume and rule view while settling on 5 failures per user/IP |
| `r3-suppression-15m.png` | tuning session, 2026-12-03 | Alert suppression by `TargetUserName`, 15 minutes (Technical Preview) |
| `r3-loggontype3-4seq.png` | campaign, 2026-12-04 | R3 after accepting `LogonType in ("3","10")`: 4 sequence alerts |
| `r4-newterms-rule-1alert.png` | overnight run, 2026-12-05 | R4 New Terms rule (`UPN` + country, 30d) with 1 alert |
| `r4-public-fixture-1alert.png` | overnight run, 2026-12-05 | R4 with both `fixture-signin-*` and `signin-public-*` index patterns |
| `r4-public-q8-5events.png` | overnight run, 2026-12-05 | Q8 on the public sample: 3 × `50074` then 2 × `0` |

The five-slot evidence set per scenario (`01-overview` … `05-investigation`)
lives in the detection lab repository (`soc-detection-lab/screenshots/`). This
folder holds the tuning-specific captures that support the R3/R4 decisions.
