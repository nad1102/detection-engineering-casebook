# 02 — Suspicious PowerShell script block

| | |
|---|---|
| **ATT&CK** | T1059.001 — PowerShell; T1027 — Obfuscated Files or Information |
| **Scenario** | Encoded or download-and-execute PowerShell executed on a workstation |
| **Rule** | R2 |
| **Query** | Q2 |
| **Sigma** | [`r2_powershell_suspicious_4104.yml`](../detections/sigma/r2_powershell_suspicious_4104.yml) |
| **Status** | **Validated** — executed against lab telemetry (2026-12-05) |
| **Last updated** | 2026-12-05 |
| **Rule IDs** | R2 `d4b7e2a1-6c58-4f91-8a3d-2e7b5c9f1a46` (threshold, 3 events / 5 min per host) · R2-old `287630b6-bcc7-4455-ac4d-86be32e481a2` (per-event query, deprecated) |

---

## 1. Technique and attacker intent

PowerShell is the default execution engine on Windows and is present on every
host, so it is the first choice for living-off-the-land tradecraft. The
attacker's goal at this stage is to run code without dropping an obvious
executable: download a payload, decode it in memory, execute it, and leave as
little on disk as possible.

Detection opportunity: **script block logging (4104)** records the code that was
executed, not just that PowerShell started. That is the difference between "a
process existed" and "here is what it did".

## 2. Telemetry required

| Source | Event ID | Fields that matter |
|---|---|---|
| PowerShell/Operational | 4104 | `ScriptBlockText`, `ScriptBlockId`, `Path`, `MessageNumber`, `MessageTotal` |
| PowerShell/Operational | 4103 | `Payload` (module invocation) — optional, high volume |
| Sysmon | 1 | `Image`, `CommandLine`, `ParentImage` for `powershell.exe` / `pwsh.exe` |

Prerequisite: Script Block Logging enabled via policy
(`EnableScriptBlockLogging = 1`). Without it, 4104 does not exist and this
detection has no data source.

`MessageNumber` / `MessageTotal` matter: large script blocks are split across
multiple 4104 events, and a keyword can land in part 2 of 5. Reassembly is a
Tier 2 problem; Tier 1 should search the whole `ScriptBlockId`.

## 3. Sigma rule

`r2_powershell_suspicious_4104.yml` matches three independent families of
indicators inside `ScriptBlockText`:

- download primitives — `DownloadString`, `DownloadFile`, `Net.WebClient`
- execution primitives — `IEX`, `Invoke-Expression`, `FromBase64String`, `-enc`
- defence evasion — `amsiInitFailed`, `AmsiUtils`, `Set-MpPreference`

One rule with three selections rather than three rules: the analyst response is
identical for all three, and separate rules would triple the alert volume for
the same investigation.

## 4. KQL implementation

> Sentinel / Log Analytics translation only — not executed in this lab. The
> measured validation below used the Elastic 8.17 rule, not this KQL.

```kql
// Q2 — suspicious 4104 content
Event
| where Source == "Microsoft-Windows-PowerShell" and EventID == 4104
| extend Script = tostring(EventData.ScriptBlockText)
| where Script has_any (
    "DownloadString", "DownloadFile", "Net.WebClient",
    "Invoke-WebRequest", "Start-BitsTransfer",
    "IEX", "Invoke-Expression", "FromBase64String",
    "-enc", "-EncodedCommand",
    "amsiInitFailed", "AmsiUtils", "Set-MpPreference", "DisableRealtimeMonitoring"
  )
| project TimeGenerated, Computer, UserID, Script
```

**Where the platforms diverge:** 4104 lands in the `Event` table, not
`SecurityEvent`. Field access is `EventData.ScriptBlockText` and must be cast
with `tostring()`. In Elastic, the field that actually carries the script text
is **`message`** — `winlog.event_data.ScriptBlockText` exists but is mapped as a
keyword with `ignore_above: 1024`, so long blocks are not searchable by
substring. This was found the hard way: the first query returned 0 rows while
the events were present.

`has_any` is a token match, not substring: it will match `IEX` as a token. For
partial tokens (`-enc` inside a longer argument) prefer `contains` and accept the
extra noise.

## 4.1 Validation record (2026-12-05)

| Measurement | Result |
|---|---|
| Query Q2 on `winlogbeat-*` | **11 events** matched; primary block at `11:04:30Z` contained `IEX (New-Object Net.Webclient).DownloadString('...SharpHound.ps1')` |
| Noise in the same result set | 10 additional obfuscated SharpHound blocks — same technique, different payload stage |
| R2 v1 (per-event query) | **48 alerts** from 8 incidents = 6 alerts per incident |
| R2 v2 (threshold 3 / 5 min per host) | **14 alerts** on the same 24 h of data |
| Alert suppression | API rejected `group_by` on threshold rules; threshold itself aggregates per host, so suppression was dropped |

The tuning decision is the core of this entry: a detection that fires six times
per incident is a detection that gets disabled. The threshold keeps the same
query and changes only the aggregation, which is why the original query is still
documented above.

## 5. False positives and handling

| Source | Looks like | How to distinguish | Decision |
|---|---|---|---|
| Software deployment (SCCM/Intune) | `Invoke-WebRequest` from a signed wrapper, SYSTEM context | Parent is the deployment agent, URL is internal | Exclude by parent process + URL domain |
| Admin onboarding scripts | `IEX` of an internal module path | Script path under `\\share\ops\` | Allow-list path, keep alert |
| Security tooling | references `AmsiUtils` during testing | Known binary signing certificate | Exclude by signer |
| Backup agents | `Start-BitsTransfer` for uploads | Fixed schedule, known service account | Exclude account, keep for hunting |

Tuning rule: exclude by **parent process + path**, never by keyword alone.
Removing `IEX` from the list to reduce noise destroys the detection.

## 6. Triage steps (Tier 1)

1. Read the script block. Decide in one sentence what it does: download, decode,
   persist, or recon.
2. Identify the parent process. `explorer.exe`/Office → user-initiated;
   `services.exe`/`w3wp.exe` → server-side, higher severity.
3. Check for a matching Sysmon 1: was `powershell.exe` launched with `-enc` or
   `-nop -w hidden`?
4. Pivot on the account: any other 4104 from the same `ScriptBlockId`?
5. Look for follow-on events: 4698 (task), 13 (Run key), 3 (network connection).

| Situation | Action | Escalation |
|---|---|---|
| Known admin script, internal URL | Document and close | None |
| Download from public IP, no execution follow-up | Isolate host, collect 4104 | Tier 2 |
| Encoded command + persistence event | Isolate, preserve memory/disk | IR on-call |
| Runs as SYSTEM from a web server | Treat as web shell / RCE | IR immediately |

## 7. Known gaps

1. **Obfuscation without keywords** — char-array concatenation, `[char]0x49+...`
   builds `IEX` at runtime and never appears literally.
2. **AMSI bypass before logging** — a successful patch can suppress later 4104
   events from the same session; the first event may still be present.
3. **Split script blocks** — keyword in a fragment that the rule does not see if
   the pipeline drops `MessageNumber`.
4. **PowerShell 7** — `pwsh.exe` writes to a different provider path on some
   builds; verify 4104 coverage for both engines.
5. **Non-PowerShell shells** — this rule says nothing about `wmic`, `mshta`,
   `rundll32`, or .NET loaders.
6. **Threshold hides a single high-value block** — grouping by host and
   requiring 3 matching blocks in 5 minutes means one encoded command from one
   host never alerts. That trade-off was accepted to cut 48 alerts to 14; the
   per-event rule is kept disabled as `R2-old` for that reason.
7. **Field mapping** — `winlog.event_data.ScriptBlockText` is a keyword with
   `ignore_above: 1024`; blocks longer than that are not searchable by
   substring. The rule queries `message` instead, which is not ECS-normalised
   and may change with a future integration update.
8. **Alert volume** — 14 alerts per 24 h is still above the 8–12 target. Lowering
   the threshold to 5 blocks would miss the smaller campaigns we generated;
   the remaining volume is accepted and documented rather than tuned away.

Detection is deliberately keyword-based because it must be explainable at
Tier 1. The gap list is the argument for pairing it with behavioural rules
(parent/child anomalies, network egress) rather than relying on it alone.
