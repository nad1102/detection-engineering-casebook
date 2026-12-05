# 05 — Scheduled task persistence

| | |
|---|---|
| **ATT&CK** | T1053.005 — Scheduled Task/Job |
| **Scenario** | A new scheduled task created to re-launch an attacker payload |
| **Rule** | — (query and hunting only, per plan) |
| **Query** | Q6 |
| **Sigma** | — |
| **Status** | **Validated** — executed against lab telemetry (2026-12-05) |
| **Last updated** | 2026-12-05 |
| **Evidence** | 2 × 4698 (`\T1053_005_OnStartup`, `\T1053_005_OnLogon`), 4 × Sysmon 1 (`schtasks.exe`) |

---

## 1. Technique and attacker intent

A scheduled task survives reboot, runs as SYSTEM if configured, and looks like
administration. Attackers use it as a cheap persistence mechanism after initial
execution — often minutes after the first payload.

The defender's advantage: creating a task is a **loud, auditable action**
(4698), and most environments create very few tasks per day, so the baseline is
small enough for a high-signal rule.

This scenario stays at query level by design: the plan calls for five rules
(R1–R5) and three hunting queries, and persistence is covered here as Q6 plus
the hunting angle.

## 2. Telemetry required

| Source | Event ID | Fields that matter |
|---|---|---|
| Security log | 4698 | `SubjectUserName`, `TaskName`, `TaskContent` (XML: action, trigger, run-as) |
| Security log | 4699 / 4700 / 4702 | task deleted / enabled / updated |
| Sysmon | 1 | `schtasks.exe` / `Register-ScheduledTask` command line |
| Sysmon | 11 | XML written under `C:\Windows\System32\Tasks\` |

Prerequisite: **"Other Object Access Events" auditing must be enabled.**
Without it there is no 4698 — this is the single most common reason the rule
appears "broken" in a new lab.

## 3. Sigma rule

None. The plan allocates this scenario to hunting, and writing a Sigma rule for
"any task created" would be a low-value rule in most estates (task creation is
legitimate administration).

If a rule is added later, the natural threshold is **task action contains a
script host** (`powershell.exe`, `cmd.exe /c`, `mshta.exe`) or **run-as SYSTEM
with a user-writable action path** — not "a task exists".

## 4. KQL implementation

> Sentinel / Log Analytics translation only — not executed in this lab. The
> measured validation below used the Elastic 8.17 rule, not this KQL.

```kql
// Q6 — scheduled task created
SecurityEvent
| where EventID == 4698
| extend TaskName = tostring(EventData.TaskName)
| extend TaskContent = tostring(EventData.TaskContentNew)
| project TimeGenerated, Computer, SubjectUserName, TaskName, TaskContent
| order by TimeGenerated desc
```

Reading `TaskContent` is the whole job: the XML contains `<Command>`,
`<Arguments>`, `<UserId>` (run-as) and `<Triggers>`. A task whose command is
`powershell.exe -enc ...` running as `SYSTEM` from `C:\Users\Public` is the
pattern to flag; a task running `C:\Program Files\Vendor\agent.exe` as
`NETWORK SERVICE` is normal administration.

## 4.1 Validation record (2026-12-05)

Atomic T1053.005 test #1 ("Scheduled Task Startup Script") was executed
manually — the framework executor fails with `Access denied`, see entry 02.
Two tasks were created within 0.041 s of each other:

| Task | Run-as | Trigger | Action |
|---|---|---|---|
| `\T1053_005_OnStartup` | `S-1-5-18` (SYSTEM) | BootTrigger | `cmd.exe /c calc.exe` |
| `\T1053_005_OnLogon` | `VM-SOCLAB-WIN01\labuser` | LogonTrigger | (test payload) |

Four Sysmon 1 events show `schtasks.exe /create` with parent `powershell.exe`
and user `labuser`, which is the chain a Tier 1 analyst should see: a shell
creating a SYSTEM task at boot.

Both tasks were deleted after evidence capture, which produces 4699 events —
useful for the "task deleted immediately after creation" hunting pivot.

The SYSTEM + BootTrigger combination is the highest-signal part: legitimate
software rarely creates a boot-triggered task running as SYSTEM from a user
profile path.

Hunting pivots worth saving alongside Q6:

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

Tuning boundary: allow-list by **task name + signer**, never disable 4698.

## 6. Triage steps (Tier 1)

1. Read the task XML: command, arguments, run-as, trigger.
2. Is the command path user-writable (`C:\Users\`, `C:\ProgramData\`, `C:\Temp`)?
3. Is the run-as account SYSTEM or a service account the user should not control?
4. Who created it (`SubjectUserName`), from which host, at what time?
5. Pivot: was there a suspicious logon or PowerShell execution in the prior
   30 minutes on the same host?

| Situation | Action | Escalation |
|---|---|---|
| Vendor task, signed binary, known name | Close with note | None |
| Task runs a script in `C:\ProgramData` as SYSTEM | Disable task, collect XML | Tier 2 |
| Task created right after a brute-force success | Persistence confirmed | IR |
| Same task name on many hosts | Campaign | IR + hunt fleet-wide |

## 7. Known gaps

1. **WMI subscription persistence** (`__EventFilter` / `CommandLineEventConsumer`)
   — no 4698, and this query sees nothing.
2. **Registry Run keys** — a different mechanism entirely; covered by hunting Q4.
3. **Startup folder** — file creation only, no security event; needs Sysmon 11.
4. **Task modification** — 4702 (updated) is often more interesting than 4698
   and is not in Q6.
5. **Audit dependency** — if "Other Object Access Events" is off, the query
   returns zero rows and looks like "no attacker activity" rather than "no data".
   Always confirm the audit subcategory first.
6. **No rule** — by design this scenario is hunting only. The day the same task
   pattern appears 10 times from 10 hosts, a threshold rule becomes justified;
   the query is ready, the rule is deliberately absent.
