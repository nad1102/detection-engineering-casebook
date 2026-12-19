# Sigma / KQL / EQL mapping table

For each of the five detections in this repo, this table lists where Sigma,
KQL, and EQL agree, where they differ, and why the differences exist.

Rule files: [`sigma/`](sigma) · queries: [`kql/queries.kql`](kql/queries.kql) ·
[`elastic/rules.eql`](elastic/rules.eql)

> **Scope:** the KQL column is a Microsoft Sentinel / Log Analytics translation.
> It is reference documentation only: no Sentinel workspace was available, so it
> was never executed. Every measured number in this repo comes from the Elastic
> 8.17 lab (Kibana KQL and EQL).

## Short version

Sigma defines **what to match**. KQL and EQL define **how to window, join, and
count it**. Any threshold or two-event correlation inside Sigma is advisory
intent, while the SIEM query is what actually runs. Writing down the gap stops
a "portable rule" from silently behaving differently on two platforms.

## Per-rule divergence

### R1: brute force volume (4625)

| Aspect | Sigma | KQL (Sentinel) | EQL (Elastic) |
|---|---|---|---|
| Event selection | `EventID: 4625` | `EventID == 4625` in `SecurityEvent` | `winlog.event_id == 4625` (via `event.outcome` if ECS mapping present) |
| Threshold (>=5) | not expressible portably | `summarize count() by TargetUserName, bin(TimeGenerated, 10m)` | `sequence ... with maxspan=10m` and five failure events |
| Grouping key | n/a | account and source IP | not applicable: shipped R1 is a Kibana threshold, not an EQL sequence |
| Consequence | The KQL groups by account and source IP; the validated R1 is a threshold rule, so there is no EQL equivalent to compare. |

### R2: suspicious PowerShell (4104)

| Aspect | Sigma | KQL | EQL |
|---|---|---|---|
| Source table | `service: powershell` | `Event` with `Source == "Microsoft-Windows-PowerShell"`, not `SecurityEvent` | `winlog.event_id == "4104"` via winlogbeat 8.17 |
| Field access | `ScriptBlockText\|contains` | `tostring(EventData.ScriptBlockText)` (dynamic column, needs cast) | `message` (`ScriptBlockText` is keyword with `ignore_above: 1024`) |
| Match semantics | substring contains | `has_any` is token match, not substring | `:` wildcard / token match |
| Consequence | `-enc` inside a longer argument is caught by Sigma but missed by `has_any`; the KQL entry switches to `contains` for that pattern. On lab data, `message` matched 11 events; 10 were SharpHound base64 blocks documented in entry 02. |

### R3: success after failures

| Aspect | Sigma | KQL | EQL |
|---|---|---|---|
| Mechanism | `correlation: temporal` (declarative intent, not executable) | `join kind=inner` on `TargetUserName`, window via `between (LastFail .. +15m)`, plus IP equality | `sequence by TargetUserName, IpAddress with maxspan=15m` |
| Second event | n/a | `LogonType in (3, 10)` filter | `LogonType in ("3","10")` |
| Consequence | Both KQL and EQL enforce account and source IP. Grouping by account only was dropped after the campaign because RDP success and SMB failures never shared an IP (observed 2026-12-05). |

### R4: cloud sign-in anomaly

| Aspect | Sigma | KQL | EQL |
|---|---|---|---|
| Data source | `service: signinlogs` | `SigninLogs` table | no native connector in this lab |
| Country logic | n/a | `Location !in (Countries)` with `make_set(Location)` | documented as dataset exercise |
| Difference | Sigma expresses "a risky success", while KQL expresses "success after failures from a new country". They are different detections, not a 1:1 translation. |

### R5: Office spawns a shell

| Aspect | Sigma | KQL | EQL |
|---|---|---|---|
| Parent match | `ParentImage\|endswith` with full path | `tostring(ParentImage) has_any ("\winword.exe", ...)` (path fragment) | `winlog.event_data.ParentImage : "*winword.exe"` (wildcard on full path) |
| Consequence | The wildcard matches the basename anywhere, so a copied `winword.exe` in `AppData\Roaming` or `C:\Temp` still matches. That trade-off is noted in entry 04. |

## Cross-cutting differences to keep in mind

| Topic | Sigma | KQL | EQL |
|---|---|---|---|
| Time windows | `timeframe` (advisory) | `bin()` + `between` | `with maxspan=` (enforced) |
| Thresholds | not portable | `summarize ... where count() >=` | event repetition in `sequence` |
| Join/correlation | `correlation` block (declarative) | `join kind=inner` | `sequence by <field>` |
| Field typing | strings | dynamic (`tostring()` needed) | typed keywords |
| Escaping | `\|` modifiers | `"..."` with `\` escapes | quotes; backslash paths must be quoted |

## Porting checklist

1. Start from the Sigma file as the definition of what to match.
2. Pick the SIEM mechanism for thresholds (R1) or correlation (R3) rather than assuming Sigma executes them.
3. Run the query against captured events and record the hit count.
4. Create the rule only after that, and record any behavior difference in this table.
