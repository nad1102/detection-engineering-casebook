# Sigma ↔ KQL ↔ EQL — mapping table

Repo 2 content: for each of the five detections, where the three languages agree,
where they diverge, and why the divergence is intentional rather than sloppy.

Rule files: [`sigma/`](sigma) · queries: [`kql/queries.kql`](kql/queries.kql) ·
[`elastic/rules.eql`](elastic/rules.eql)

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
| Grouping key | — | account **and** source IP | account only |
| Consequence | EQL is noisier when a user fails from two devices; KQL misses nothing but is harder to read |

### R2 — suspicious PowerShell (4104)

| Aspect | Sigma | KQL | EQL |
|---|---|---|---|
| Source table | `service: powershell` | `Event` with `Source == "Microsoft-Windows-PowerShell"`, **not** `SecurityEvent` | `powershell.file.script_block_text` when the integration is loaded |
| Field access | `ScriptBlockText\|contains` | `tostring(EventData.ScriptBlockText)` — dynamic column, must cast | typed keyword |
| Match semantics | substring contains | `has_any` is **token** match, not substring | `like` / wildcard |
| Consequence | `-enc` inside a longer argument is caught by Sigma but *missed* by `has_any`; the KQL entry documents the switch to `contains` for that one pattern |

### R3 — success after failures

| Aspect | Sigma | KQL | EQL |
|---|---|---|---|
| Mechanism | `correlation: temporal` — declaration of intent, not executable | `join kind=inner` on `TargetUserName`, window via `between (LastFail .. +15m)`, plus IP equality | `sequence by user.name with maxspan=15m` |
| Second event | — | `LogonType in (3, 10)` filter | outcome/ID check |
| Consequence | KQL can enforce *same source IP*; EQL sequences group by account only, so a clean-IP success after dirty-IP failures matches in EQL but not in KQL. Both behaviours are documented, not "fixed" |

### R4 — cloud sign-in anomaly

| Aspect | Sigma | KQL | EQL |
|---|---|---|---|
| Data source | `service: signinlogs` | `SigninLogs` table | no native connector in this lab |
| Country logic | — | `Location !in (Countries)` with `make_set(Location)` | documented as dataset exercise |
| Honest statement | Sigma here expresses "a risky success"; KQL expresses "success after failures from a new country". **They are different detections**, and the casebook says so instead of claiming one translates the other |

### R5 — Office spawns a shell

| Aspect | Sigma | KQL | EQL |
|---|---|---|---|
| Parent match | `ParentImage\|endswith` with full path | `tostring(ParentImage) has_any ("\winword.exe", …)` — path fragment | `process.parent.name in ("winword.exe", …)` — **bare name, no path** |
| Consequence | EQL cannot see where winword.exe lives; a renamed `winword.exe` in `C:\Temp` matches in EQL but fails the path check in KQL. Trade-off accepted for readability, gap documented |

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
