# 04: Office application spawning a child process

| | |
|---|---|
| **ATT&CK** | T1566.001 (Spearphishing Attachment); T1204.002 (Malicious File) |
| **Scenario** | A Word document executes a macro that launches a shell |
| **Rule** | R5 |
| **Query** | Q7 |
| **Sigma** | [`r5_office_child_process.yml`](../detections/sigma/r5_office_child_process.yml) |
| **Status** | Validated on dataset (OTRF negative + EVTX-ATTACK-SAMPLES positive, 2026-12-05) |
| **Last updated** | 2026-12-05 |
| **Rule ID** | R5 `5c1f0a72-9d34-4b7e-8a61-2f0c3d9b7e14` (query, high) |
| **Scope note** | No licensed Office in the lab; positive case comes from public EVTX |

---

## 1. Technique and attacker intent

Users open Office documents by habit, so attackers often embed macros that call
`CreateObject("WScript.Shell").Run(...)` to spawn a shell or LOLBin from
`winword.exe`.

The key signal is the **parent-child relationship**, not the payload itself:
`winword.exe -> powershell.exe/cmd.exe/mshta.exe` is rare on normal
workstations.

## 2. Telemetry required

| Source | Event ID | Fields that matter |
|---|---|---|
| Sysmon | 1 | `ParentImage`, `Image`, `CommandLine`, `User`, `IntegrityLevel` |
| Security log (fallback) | 4688 | `ParentProcessName`, `NewProcessName`, `CommandLine` (requires command-line auditing) |

Sysmon 1 is preferred over 4688 because 4688 omits full paths or integrity
levels in some configurations, and macro child processes often exit quickly.

Because there is no licensed Office in this lab, the scenario runs against
public EVTX captures and records that constraint explicitly.

## 3. Sigma rule

`r5_office_child_process.yml` combines two selections (Office parents and
shell/LOLBin children) with `condition: selection_parent and selection_child`.

Left out of the child list on purpose: `splwow64.exe` (printing),
`rundll32.exe` from `explorer.exe`, and signed Office add-in launchers. Those
noise sources belong in tuning notes rather than in the base rule.

## 4. KQL implementation

> Sentinel / Log Analytics translation only, not executed in this lab. The
> measured results below come from the Elastic 8.17 rule.

```kql
// Q7 — Office spawns a shell or LOLBin
Event
| where Source == "Microsoft-Windows-Sysmon" and EventID == 1
| extend Parent = tostring(ParentImage), Child = tostring(Image)
| where Parent has_any ("\winword.exe", "\excel.exe", "\powerpnt.exe", "\outlook.exe")
| where Child has_any (
    "\cmd.exe", "\powershell.exe", "\pwsh.exe", "\wscript.exe",
    "\cscript.exe", "\mshta.exe", "\rundll32.exe", "\regsvr32.exe",
    "\certutil.exe", "\bitsadmin.exe"
  )
| project TimeGenerated, Computer, User, Parent, Child, CommandLine
```

**Divergence:** Sysmon fields in Log Analytics are dynamic, so comparisons need
`tostring()`. Elastic maps the same event to keyword fields
`process.parent.name` and `process.name` with the directory path stripped
(`winword.exe` instead of `C:\...\winword.exe`), so the Elastic rule matches
bare filenames.

Leading-backslash `has_any` fragments will miss children launched via UNC paths
without a drive letter.

## 4.1 Validation record (2026-12-05)

With no licensed Office on the lab host, validation used two public EVTX
sources with opposite expected outcomes:

| Source | Result |
|---|---|
| OTRF `covenant_dcom_executeexcel4macro_allowed.zip` (8,121 events) | `EXCEL.EXE -> AppVDllSurrogate64.exe`: **negative** (COM surrogate is legitimate; R5 stayed silent) |
| EVTX-ATTACK-SAMPLES commit `4ceed2f4`, `sideloading_uacbypass_rundll32_injection_c2.evtx` (host MSEDGEWIN10, 2020-10-17) | **positive**: 2 pairs matched (`WINWORD.EXE -> rundll32.exe` and `WINWORD.EXE -> cmd.exe` with `cmd /c ping 127.0.0.1 && del wwlib.dll`) |

Q7 returned 4 `winword`-parent events (2 matching R5) and 0 for `excel`,
matching the child list.

Because the sample is a **DLL sideloading** case, the parent lives at
`...\AppData\Roaming\WINWORD.exe`, not under `Program Files`. Matching on
filename caught it; requiring `Program Files` would have missed it.

## 5. False positives and handling

| Source | Looks like | How to distinguish | Decision |
|---|---|---|---|
| Office add-ins | signed DLL host spawning a helper | child signed, parent add-in path | Allow-list by signer |
| Mail-merge / export macros | `cmd.exe` to copy a file | command line contains a temp path, no network | Reduce to low, keep record |
| PDF/Office preview handlers | `rundll32.exe` from Explorer, not Office | parent is `explorer.exe` | Out of scope by design |
| Legitimate automation | scheduled macro launching a script | runs at fixed time under a service account | Exclude account, keep rule |

Allow-list by **signature and parent path** instead of removing `cmd.exe`.

## 6. Triage steps (Tier 1)

1. Confirm the parent really is Office (check full path, not just filename).
2. Read the child command line for downloads, encoded payloads, or local scripts.
3. Check the source document: filename, origin (email, USB, download), and
   `Zone.Identifier` if present.
4. Pivot for follow-on activity: Sysmon 3 (network), 11 (file create in temp),
   13 (Run keys).
5. Contain: isolate host, preserve document, block hash if known.

| Situation | Action | Escalation |
|---|---|---|
| Office -> cmd.exe, benign command, known macro | Document, notify user | None |
| Office -> powershell -enc | Isolate host, collect document | Tier 2 |
| Office -> mshta/certutil with URL | Assume payload execution | IR on-call |
| Same document opened on multiple hosts | Campaign, not single incident | IR + comms |

## 7. Known gaps

Process injection misses Sysmon 1 entirely because no child process is
created; covering that requires Sysmon 8/10 or memory forensics. Similarly,
memory-corruption exploits may spawn a benign process first, and signed LOLBins
with ordinary command lines need deeper inspection.

Other boundaries in scope and telemetry:

- Non-Office document viewers (PDF readers, archive tools, browsers) are outside
  this rule.
- No licensed Word install exists in the lab, so validation is dataset-only and
  comes from a 2020 capture of `MSEDGEWIN10`. Screenshots keep that index
  separate from `winlogbeat-*`.
- Matching only the parent filename (`endswith winword.exe`) caught the
  sideloaded copy under `AppData\Roaming`, at the cost of missing renamed
  Office binaries and matching any unrelated binary named `winword.exe`.
- `AppVDllSurrogate64.exe` from Office is legitimate COM behavior and stays
  excluded; broadening the child list (`dllhost.exe`, extra `rundll32.exe`
  cases) will reintroduce that noise.
