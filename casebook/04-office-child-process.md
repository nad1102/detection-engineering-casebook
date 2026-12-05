# 04 — Office application spawning a child process

| | |
|---|---|
| **ATT&CK** | T1566.001 — Spearphishing Attachment; T1204.002 — Malicious File |
| **Scenario** | A Word document executes a macro that launches a shell |
| **Rule** | R5 |
| **Query** | Q7 |
| **Sigma** | [`r5_office_child_process.yml`](../detections/sigma/r5_office_child_process.yml) |
| **Status** | **Validated (dataset)** — OTRF negative + EVTX-ATTACK-SAMPLES positive, 2026-12-05 |
| **Last updated** | 2026-12-05 |
| **Rule ID** | R5 `5c1f0a72-9d34-4b7e-8a61-2f0c3d9b7e14` (query, high) |
| **Honest label** | No licensed Office in the lab; the positive case comes from public EVTX |

---

## 1. Technique and attacker intent

A document is the most trusted executable in an office: users open attachments
by reflex, and Word is allowed to launch things. The attacker's payload is
usually a macro that calls `CreateObject("WScript.Shell").Run(...)`, producing a
child process from `winword.exe`.

The behaviour that matters is the **parent-child edge**, not the payload:
`winword.exe → powershell.exe/cmd.exe/mshta.exe` is abnormal in almost every
environment, regardless of what the child then does.

## 2. Telemetry required

| Source | Event ID | Fields that matter |
|---|---|---|
| Sysmon | 1 | `ParentImage`, `Image`, `CommandLine`, `User`, `IntegrityLevel` |
| Security log (fallback) | 4688 | `ParentProcessName`, `NewProcessName`, `CommandLine` (requires command-line auditing) |

Why Sysmon rather than 4688: 4688 gives process names but not the full path or
integrity level in every configuration, and macro-launched children are often
short-lived. Sysmon 1 is the reliable source for the parent-child edge.

Prerequisite for this scenario: an actual Office installation, or a synthetic
event carrying `ParentImage` ending in `winword.exe`. If neither exists, the
scenario is documented against a public dataset and the gate is recorded as
failed, not hidden.

## 3. Sigma rule

`r5_office_child_process.yml` uses two selections — Office parents and
shell/LOLBin children — joined by `condition: selection_parent and
selection_child`. Both must be true for the same event.

Deliberately excluded from the child list: `splwow64.exe` (printing),
`rundll32.exe` when parent is `explorer.exe`, and any signed Office add-in
launcher. Those are the top false positives and belong in tuning notes, not in
the detection.

## 4. KQL implementation

> Sentinel / Log Analytics translation only — not executed in this lab. The
> measured validation below used the Elastic 8.17 rule, not this KQL.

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

**Divergence:** Sysmon fields in Log Analytics are dynamic strings, so every
comparison needs `tostring()`. Elastic maps the same event to
`process.parent.name` / `process.name` as keywords — no casting, but the values
lose the path (`winword.exe`, not `C:\...\winword.exe`), which is why the Elastic
version compares bare names.

`has_any` with a leading backslash is a path-fragment match; it will not match a
child launched from a UNC path without the drive letter form. Documented, accepted.

## 4.1 Validation record (2026-12-05)

No licensed Office exists on the lab host, so validation ran on two public
telemetry sources with opposite outcomes:

| Source | Result |
|---|---|
| OTRF `covenant_dcom_executeexcel4macro_allowed.zip` (8,121 events) | `EXCEL.EXE → AppVDllSurrogate64.exe` — **negative**: COM surrogate is legitimate, R5 correctly stays silent |
| EVTX-ATTACK-SAMPLES commit `4ceed2f4`, `sideloading_uacbypass_rundll32_injection_c2.evtx` (host MSEDGEWIN10, 2020-10-17) | **positive**: 2 pairs matched — `WINWORD.EXE → rundll32.exe` and `WINWORD.EXE → cmd.exe` (`cmd /c ping 127.0.0.1 && del wwlib.dll`) |

Q7 on the ingested index returned 4 winword-parent events (2 matching R5) and 0
for excel — consistent with the rule's child list.

The sample is a **DLL sideloading** case: the parent is
`...\AppData\Roaming\WINWORD.exe`, a copy of the binary placed by the attacker,
not a real Office install. R5 matches by filename, so it catches the sideload;
a rule that required the parent path to be under `Program Files` would have
missed it. That trade-off is deliberate and is stated in the gaps.

## 5. False positives and handling

| Source | Looks like | How to distinguish | Decision |
|---|---|---|---|
| Office add-ins | signed DLL host spawning a helper | child signed, parent add-in path | Allow-list by signer |
| Mail-merge / export macros | `cmd.exe` to copy a file | command line contains a temp path, no network | Reduce to low, keep record |
| PDF/Office preview handlers | `rundll32.exe` from Explorer, not Office | parent is `explorer.exe` | Out of scope by design |
| Legitimate automation | scheduled macro launching a script | runs at fixed time under a service account | Exclude account, keep rule |

The tuning boundary: allow by **signature and parent path**, never by removing
`cmd.exe` from the list.

## 6. Triage steps (Tier 1)

1. Confirm the parent really is Office (path, not just name).
2. Read the child command line: download, encoded payload, or local file?
3. Check the document: filename, source (email attachment, USB, download),
   `Zone.Identifier` if available.
4. Pivot: any Sysmon 3 (network) from the child, any 11 (file create) in temp,
   any 13 (Run key) moments later?
5. Contain: isolate the host, preserve the document, block the hash if known.

| Situation | Action | Escalation |
|---|---|---|
| Office → cmd.exe, benign command, known macro | Document, notify user | None |
| Office → powershell -enc | Isolate host, collect document | Tier 2 |
| Office → mshta/certutil with URL | Assume payload execution | IR on-call |
| Same document opened on multiple hosts | Campaign, not incident | IR + comms |

## 7. Known gaps

1. **Injection instead of execution** — a macro that injects into an existing
   process creates no child process; Sysmon 1 sees nothing. Requires Sysmon 8/10
   or memory analysis.
2. **Exploit path** — a memory-corruption exploit may spawn a child only after
   the payload runs; the first child may look benign.
3. **Signed LOLBins** — a signed binary in the child list with a legitimate
   command line is indistinguishable without command-line semantics.
4. **Non-Office documents** — PDF readers, archive tools, and browsers spawning
   shells are out of scope for this rule.
5. **Gate dependency** — without Word in the lab, this entry is validated on a
   public dataset; the README must say "dataset", not imply a live simulation.
6. **Name-based parent match** — `endswith winword.exe` catches sideloaded
   copies (which helped here) but also matches any renamed binary. Conversely a
   renamed Office binary evades it entirely. Path + signature would be stricter,
   at the cost of the sideloading case.
7. **Dataset is not your telemetry** — the positive events come from a 2020
   capture of another machine; timestamps and host names are foreign. Any
   screenshot of this scenario must show the dataset index, not mix it with
   `winlogbeat-*`.
8. **COM surrogate noise** — Office spawning `AppVDllSurrogate64.exe` is
   legitimate and must remain silent. If a future child list is broadened
   (`dllhost.exe`, `rundll32.exe` from Office), this false positive returns.
