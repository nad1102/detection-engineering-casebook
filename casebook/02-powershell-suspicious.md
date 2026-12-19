# 02: Suspicious PowerShell script block

| | |
|---|---|
| **ATT&CK** | T1059.001 (PowerShell); T1027 (Obfuscated Files or Information) |
| **Scenario** | Encoded or download-and-execute PowerShell executed on a workstation |
| **Rule** | R2 |
| **Query** | Q2 |
| **Sigma** | [`r2_powershell_suspicious_4104.yml`](../detections/sigma/r2_powershell_suspicious_4104.yml) |
| **Status** | Validated against lab telemetry (2026-12-05) |
| **Last updated** | 2026-12-05 |
| **Rule IDs** | R2 `d4b7e2a1-6c58-4f91-8a3d-2e7b5c9f1a46` (threshold, 3 events / 5 min per host) · R2-old `287630b6-bcc7-4455-ac4d-86be32e481a2` (per-event query, deprecated) |

---

## 1. Technique and attacker intent

PowerShell ships on every Windows host, making it a common living-off-the-land
tool. Attackers use it to download a payload, decode it in memory, and run it
without dropping an obvious binary on disk.

**Script block logging (4104)** records the executed code itself rather than
just the process start event, which gives analysts the actual commands instead
of only seeing `powershell.exe`.

## 2. Telemetry required

| Source | Event ID | Fields that matter |
|---|---|---|
| PowerShell/Operational | 4104 | `ScriptBlockText`, `ScriptBlockId`, `Path`, `MessageNumber`, `MessageTotal` |
| PowerShell/Operational | 4103 | `Payload` (module invocation, optional and noisy) |
| Sysmon | 1 | `Image`, `CommandLine`, `ParentImage` for `powershell.exe` / `pwsh.exe` |

Prerequisite: Script Block Logging enabled via policy
(`EnableScriptBlockLogging = 1`). Without it, event 4104 is not logged.

`MessageNumber` and `MessageTotal` matter when large script blocks are split
across multiple 4104 events, because a keyword can land in part 2 of 5.
Reassembly is usually a Tier 2 task; at Tier 1, pivot on the full
`ScriptBlockId`.

## 3. Sigma rule

`r2_powershell_suspicious_4104.yml` matches three keyword groups inside
`ScriptBlockText`:

- Download primitives: `DownloadString`, `DownloadFile`, `Net.WebClient`
- Execution primitives: `IEX`, `Invoke-Expression`, `FromBase64String`, `-enc`
- Defense evasion: `amsiInitFailed`, `AmsiUtils`, `Set-MpPreference`

Keeping all three in one rule avoids tripling alerts for the same host session,
since the initial triage steps are the same.

## 4. KQL implementation

> Sentinel / Log Analytics translation only, not executed in this lab. The
> measured results below come from the Elastic 8.17 rule.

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

**Platform differences:** 4104 lands in `Event`, not `SecurityEvent`.
`EventData.ScriptBlockText` must be cast with `tostring()`. In Elastic, the
searchable script text is **`message`** because
`winlog.event_data.ScriptBlockText` is mapped as a keyword with
`ignore_above: 1024`, so long blocks are skipped by substring queries. The
first Elastic query returned 0 rows even though the events were in the index.

`has_any` matches tokens rather than arbitrary substrings, so it catches `IEX`
as a standalone token. For partial matches like `-enc` inside a longer
argument, use `contains` and accept extra noise.

## 4.1 Validation record (2026-12-05)

| Measurement | Result |
|---|---|
| Query Q2 on `winlogbeat-*` | **11 events** matched; primary block at `11:04:30Z` contained `IEX (New-Object Net.Webclient).DownloadString('...SharpHound.ps1')` |
| Noise in the same result set | 10 additional obfuscated SharpHound blocks (same technique, different payload stage) |
| R2 v1 (per-event query) | **48 alerts** from 8 incidents = 6 alerts per incident |
| R2 v2 (threshold 3 / 5 min per host) | **14 alerts** on the same 24 h of data |
| Alert suppression | API rejected `group_by` on threshold rules; threshold itself aggregates per host, so suppression was dropped |

Six alerts for one incident creates alert fatigue fast, so I switched R2 to a
threshold rule (3 matching blocks per host in 5 minutes). The underlying query
stayed the same; I kept the old per-event version above for reference.

## 5. False positives and handling

| Source | Looks like | How to distinguish | Decision |
|---|---|---|---|
| Software deployment (SCCM/Intune) | `Invoke-WebRequest` from a signed wrapper, SYSTEM context | Parent is the deployment agent, URL is internal | Exclude by parent process + URL domain |
| Admin onboarding scripts | `IEX` of an internal module path | Script path under `\\share\ops\` | Allow-list path, keep alert |
| Security tooling | references `AmsiUtils` during testing | Known binary signing certificate | Exclude by signer |
| Backup agents | `Start-BitsTransfer` for uploads | Fixed schedule, known service account | Exclude account, keep for hunting |

Exclude by **parent process and path**, not by dropping keywords like `IEX`.

## 6. Triage steps (Tier 1)

1. Read the script block and summarize what it does (download, decode, persist,
   or recon).
2. Check the parent process: `explorer.exe` or Office points to a user action;
   `services.exe` or `w3wp.exe` points to server-side execution.
3. Look for a matching Sysmon 1 showing `-enc` or `-nop -w hidden`.
4. Pivot on `ScriptBlockId` for any remaining fragments.
5. Check follow-on events: 4698 (task), 13 (Run key), 3 (network connection).

| Situation | Action | Escalation |
|---|---|---|
| Known admin script, internal URL | Document and close | None |
| Download from public IP, no execution follow-up | Isolate host, collect 4104 | Tier 2 |
| Encoded command + persistence event | Isolate, preserve memory/disk | IR on-call |
| Runs as SYSTEM from a web server | Treat as web shell / RCE | IR immediately |

## 7. Known gaps

Runtime obfuscation (for example `[char]0x49+...` building `IEX` dynamically)
bypasses literal keyword checks. A working AMSI bypass can also suppress later
4104 events in the same session, leaving only the initial block. If the log
pipeline drops `MessageNumber` fragments, a keyword in one chunk can be missed.

Environment coverage also has boundaries: `pwsh.exe` (PowerShell 7) writes to a
different provider path on some builds, and non-PowerShell launchers (`wmic`,
`mshta`, `rundll32`, .NET loaders) are out of scope for this rule.

Three implementation trade-offs remain:

- Requiring 3 matching blocks per host in 5 minutes drops a single standalone
  encoded command. I accepted that to cut alerts from 48 to 14 and kept the old
  per-event rule disabled as `R2-old`.
- Querying `message` works around `winlog.event_data.ScriptBlockText` having
  `ignore_above: 1024`, but `message` is not ECS-normalized and could shift in
  future integration updates.
- Even at 14 alerts per 24 h (slightly above an 8-12 target), raising the
  threshold to 5 blocks would miss smaller test clusters, so the volume is
  left as-is.

Because keyword matching stays easy to read at Tier 1, it is best paired with
behavioral rules (parent/child anomalies, egress) rather than used alone.
