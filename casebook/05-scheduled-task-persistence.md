# 05: Scheduled task persistence

| | |
|---|---|
| **ATT&CK** | T1053.005 (Scheduled Task/Job) |
| **Scenario** | A new scheduled task created to re-launch an attacker payload |
| **Rule** | Hunting only in this casebook; later promoted to `R6` + `R6b` in [`soc-detection-lab`](https://github.com/nad1102/soc-detection-lab) |
| **Query** | Q6 |
| **Sigma** | None in this repo (see `soc-detection-lab` for `R6` + `R6b`) |
| **Status** | Validated against lab telemetry (2026-12-05) |
| **Last updated** | 2026-12-05 |
| **Evidence** | 2 x 4698 (`\T1053_005_OnStartup`, `\T1053_005_OnLogon`), 4 x Sysmon 1 (`schtasks.exe`) |

---

## 1. Technique and attacker intent

Scheduled tasks survive reboot, can run as SYSTEM, and blend in with routine
administration. Attackers frequently create one shortly after initial execution
for persistence.

Task creation generates an auditable event (`4698`), and most workstations
create very few tasks per day, which gives defenders a relatively small
baseline.

In this original 5-scenario casebook, persistence stayed at the hunting query
level (`Q6`). In the companion [`soc-detection-lab`](https://github.com/nad1102/soc-detection-lab)
repo, it was later expanded into rules `R6` and `R6b`.

## 2. Telemetry required

| Source | Event ID | Fields that matter |
|---|---|---|
| Security log | 4698 | `SubjectUserName`, `TaskName`, `TaskContent` (XML: action, trigger, run-as) |
| Security log | 4699 / 4700 / 4702 | task deleted / enabled / updated |
| Sysmon | 1 | `schtasks.exe` / `Register-ScheduledTask` command line |
| Sysmon | 11 | XML written under `C:\Windows\System32\Tasks\` |

Prerequisite: **"Other Object Access Events" auditing must be enabled.**
Without it, event `4698` never logs, which is a common reason task queries look
empty in fresh labs.

## 3. Sigma rule

No Sigma file is stored in this casebook, since this repo originally treated
T1053.005 as hunting query `Q6`. Alerting on every `4698` event creates too much
noise from legitimate software updates and installers.

Filtering on **task action contents** (script hosts like `powershell.exe`,
`cmd.exe /c`, `mshta.exe`) or **SYSTEM tasks running from user-writable paths**
is the right way to promote `Q6` into a rule. In
[`soc-detection-lab`](https://github.com/nad1102/soc-detection-lab), that
became `R6` + `R6b` (`4698` `TaskContent`), which hit **5/25** real lab tasks
(4 attack tasks + 1 deliberate `\LAB_NOISE` task) and **0/20** built-in Windows
tasks after removing `'http://'` (which false-matched the XML `xmlns` header on
25/25 tasks).

## 4. KQL implementation

> Sentinel / Log Analytics translation only, not executed in this lab. The
> measured results below come from Elastic 8.17.

```kql
// Q6 — scheduled task created
SecurityEvent
| where EventID == 4698
| extend TaskName = tostring(EventData.TaskName)
| extend TaskContent = tostring(EventData.TaskContentNew)
| project TimeGenerated, Computer, SubjectUserName, TaskName, TaskContent
| order by TimeGenerated desc
```

Most triage happens inside `TaskContent`, which holds `<Command>`,
`<Arguments>`, `<UserId>` (run-as), and `<Triggers>`. A task running
`powershell.exe -enc ...` as `SYSTEM` from `C:\Users\Public` stands out
immediately compared to `C:\Program Files\Vendor\agent.exe` running as
`NETWORK SERVICE`.

## 4.1 Validation record (2026-12-05)

Atomic T1053.005 test #1 ("Scheduled Task Startup Script") was run manually
because the Atomic executor hit `Access denied` in this lab (see entry 02). Two
tasks were created 0.041 s apart:

| Task | Run-as | Trigger | Action |
|---|---|---|---|
| `\T1053_005_OnStartup` | `S-1-5-18` (SYSTEM) | BootTrigger | `cmd.exe /c calc.exe` |
| `\T1053_005_OnLogon` | `VM-SOCLAB-WIN01\labuser` | LogonTrigger | (test payload) |

Four Sysmon 1 events recorded `schtasks.exe /create` spawned by
`powershell.exe` under `labuser`. Both tasks were deleted after capture,
generating `4699` events that help test the "created then deleted" pivot.

SYSTEM plus `BootTrigger` is the sharpest signal here, since normal software
rarely registers boot-time SYSTEM tasks from a user profile path.

Useful hunting pivot alongside Q6:

```kql
// tasks created briefly after a suspicious logon
SecurityEvent
| where EventID in (4698, 4624)
| extend Kind = iff(EventID == 4698, "task", "logon")
| order by Computer, TimeGenerated asc
| serialize
| where Kind == "task" and prev(Kind) == "logon" and prev(Computer) == Computer
```

## 5. False positives and handling

| Source | Looks like | How to distinguish | Decision |
|---|---|---|---|
| Software installers | task created during deployment window | parent is `msiexec.exe`, command in Program Files | Exclude deployment account |
| Backup agents | daily task, vendor path | stable name, signed binary | Allow-list by task name prefix |
| IT maintenance scripts | `cmd.exe /c` at night | known admin account, change ticket | Keep alert at low severity |
| Update orchestrators | task recreated after patch | same GUID/name every time | Allow-list by name |

Allow-list by **task name and signer** rather than turning off `4698`.

## 6. Triage steps (Tier 1)

1. Read the task XML: command, arguments, run-as user, and trigger.
2. Check whether the command path is user-writable (`C:\Users\`,
   `C:\ProgramData\`, `C:\Temp`).
3. Check whether run-as is SYSTEM or a privileged service account.
4. Confirm who created it (`SubjectUserName`), on which host, and when.
5. Check the prior 30 minutes on that host for suspicious logons or PowerShell
   execution.

| Situation | Action | Escalation |
|---|---|---|
| Vendor task, signed binary, known name | Close with note | None |
| Task runs a script in `C:\ProgramData` as SYSTEM | Disable task, collect XML | Tier 2 |
| Task created right after a brute-force success | Persistence confirmed | IR |
| Same task name on many hosts | Campaign | IR + hunt fleet-wide |

## 7. Known gaps

`Q6` only watches `4698` task creation. It misses other persistence routes such
as WMI event subscriptions (`__EventFilter` / `CommandLineEventConsumer`),
Registry Run keys (covered separately by hunting Q4), and Startup folder drops
(which need Sysmon 11).

It also omits `4702` task modifications, which attackers sometimes abuse to
hijack an existing task rather than register a new one. If "Other Object Access
Events" auditing is disabled, `Q6` returns zero rows with no warning, so verify
the audit policy first.

Within this repo, Entry 05 stays at the hunting-query stage; the promoted rules
(`R6` and `R6b`) live in [`soc-detection-lab`](https://github.com/nad1102/soc-detection-lab).
