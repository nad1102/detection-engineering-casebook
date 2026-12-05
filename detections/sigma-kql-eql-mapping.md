# Sigma ↔ KQL ↔ EQL — mapping table

Repo 2 content: for each of the five detections, where the three languages agree,
where they diverge, and why the divergence is intentional rather than sloppy.

Rule files: [`sigma/`](sigma) · queries: [`kql/queries.kql`](kql/queries.kql) ·
[`elastic/rules.eql`](elastic/rules.eql)

> **Scope:** the KQL column is a Microsoft Sentinel / Log Analytics translation.
> It is documentation, not validation: no Sentinel workspace was available, so it
> was never executed. Every measured number in this repository comes from the
> Elastic 8.17 lab (Kibana KQL and EQL), not from Sentinel.

## The one-line version

Sigma says **what to match**. KQL and EQL say **how to window, join and count
it**. Any threshold or two-event correlation written into Sigma is advisory
intent; the SIEM implementation is the executable truth. Pretending otherwise
is how a "portable rule" ends up meaning different things on two platforms.

## Per-rule divergence

### R1 — brute force volume (4625)

| Aspect | Sigma | KQL (Sentinel) | EQL (Elastic) |
|---|---|---|---|
| Event selection | `EventID: 4625` | `EventID == 4625` in `SecurityEvent` | `winlog.event_id == 4625` (via `event.outcome` if ECS mapping present) |
| Threshold (≥5) | not expressible portably | `summarize count() by TargetUserName, bin(TimeGenerated, 10m)` | `sequence … with maxspan=10m` and five failure events |
| Grouping key | — | account **and** source IP | not applicable — the shipped R1 is a Kibana threshold, not an EQL sequence |
| Consequence | The KQL groups by account and source IP; the validated R1 is a threshold rule, so there is no EQL equivalent to compare. |

### R2 — suspicious PowerShell (4104)

| Aspect | Sigma | KQL | EQL |
|---|---|---|---|
| Source table | `service: powershell` | `Event` with `Source == "Microsoft-Windows-PowerShell"`, **not** `SecurityEvent` | `winlog.event_id == "4104"` via winlogbeat 8.17 |
| Field access | `ScriptBlockText\|contains` | `tostring(EventData.ScriptBlockText)` — dynamic column, must cast | `message` — ScriptBlockText is keyword with `ignore_above: 1024` |
| Match semantics | substring contains | `has_any` is **token** match, not substring | `:` wildcard / token match |
| Consequence | `-enc` inside a longer argument is caught by Sigma but *missed* by `has_any`; the KQL entry documents the switch to `contains` for that one pattern. On the lab data, `message` matched 11 events; 10 were SharpHound base64, the false positive documented in entry 02. |

### R3 — success after failures

| Aspect | Sigma | KQL | EQL |
|---|---|---|---|
| Mechanism | `correlation: temporal` — declaration of intent, not executable | `join kind=inner` on `TargetUserName`, window via `between (LastFail .. +15m)`, plus IP equality | `sequence by TargetUserName, IpAddress with maxspan=15m` |
| Second event | — | `LogonType in (3, 10)` filter | `LogonType in ("3","10")` |
| Consequence | Both KQL and EQL enforce the same account **and** source IP. Grouping by account only was rejected after the campaign: RDP success and SMB failures never share an IP (observed 2026-12-05). |

### R4 — cloud sign-in anomaly

| Aspect | Sigma | KQL | EQL |
|---|---|---|---|
| Data source | `service: signinlogs` | `SigninLogs` table | no native connector in this lab |
| Country logic | — | `Location !in (Countries)` with `make_set(Location)` | documented as dataset exercise |
| Honest statement | Sigma here expresses "a risky success"; KQL expresses "success after failures from a new country". **They are different detections**, and the casebook says so instead of claiming one translates the other |

### R5 — Office spawns a shell

| Aspect | Sigma | KQL | EQL |
|---|---|---|---|
| Parent match | `ParentImage\|endswith` with full path | `tostring(ParentImage) has_any ("\winword.exe", …)` — path fragment | `winlog.event_data.ParentImage : "*winword.exe"` — wildcard on the full path |
| Consequence | The wildcard matches the basename anywhere, so a renamed `winword.exe` in `C:\Temp` still matches; the gap is documented rather than hidden. |

## Cross-cutting differences worth memorising

| Topic | Sigma | KQL | EQL |
|---|---|---|---|
| Time windows | `timeframe` (advisory) | `bin()` + `between` | `with maxspan=` (enforced) |
| Thresholds | not portable | `summarize … where count() >=` | event repetition in `sequence` |
| Join/correlation | `correlation` block (declarative) | `join kind=inner` | `sequence by <field>` |
| Field typing | strings | dynamic — `tostring()` everywhere | typed keywords |
| Escaping | `\|` modifiers | `"..."` with `\` escapes | quotes; no backslash paths unquoted |

## How to port a rule, step by step

1. Take the Sigma file as the definition of *what matches*.
2. Find the SIEM-side mechanism for threshold (R1) or correlation (R3) — never
   try to express it in Sigma and hope.
3. Write the query, run it against captured events, and record the row count.
4. Only then create the rule, and file any semantic difference in this table.
