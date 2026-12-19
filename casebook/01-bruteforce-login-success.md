# 01: Brute force followed by a successful logon

| | |
|---|---|
| **ATT&CK** | T1110.001 (Password Guessing) |
| **Scenario** | Repeated failed logons against one account, followed by a success from the same source |
| **Rule** | R1 (volume), R3 (success after failures) |
| **Query** | Q1, Q3 |
| **Sigma** | [`r1_bruteforce_failed_logons.yml`](../detections/sigma/r1_bruteforce_failed_logons.yml), [`r3_success_after_bruteforce.yml`](../detections/sigma/r3_success_after_bruteforce.yml) |
| **Status** | Validated against lab telemetry (2026-12-05) |
| **Last updated** | 2026-12-05 |
| **Rule IDs** | R1 `1d4ca631-34da-443e-a185-02c650a1192c` (threshold) · R3 `22e587a8-3dd9-4b45-8d88-85888ab6dc49` (EQL sequence) |

---

## 1. Technique and attacker intent

Password guessing against a known account requires no exploit, malware, or user
interaction. An attacker either sprays one password across many accounts at low
volume or runs a wordlist against a single account.

Failed logons happen all the time. What actually tells you something went
wrong is a **4624 success from the same source IP right after a burst of
4625s**.

So this scenario uses two rules that work together:

- R1 asks whether someone is guessing passwords.
- R3 checks whether they got in.

## 2. Telemetry required

| Source | Event ID | Fields that matter |
|---|---|---|
| Security log | 4625 | `TargetUserName`, `IpAddress`, `LogonType`, `Status`/`SubStatus`, `WorkstationName`, `Computer` |
| Security log | 4624 | `TargetUserName`, `IpAddress`, `LogonType` (2 console, 3 network, 10 RDP), `LogonProcessName` |
| Sysmon (optional) | 1 | Correlate a successful logon with the first process spawned under it |

Sub-status codes useful during triage:

- `0xC000006A`: wrong password (real guessing)
- `0xC0000064`: account does not exist (enumeration)
- `0xC0000234`: account locked out
- `0xC0000072`: account disabled

## 3. Sigma rule

The Sigma files hold only the base selection because Sigma has no portable
threshold syntax. Counting and time windowing live in the SIEM layer:

- `r1_bruteforce_failed_logons.yml`: event selection for 4625.
- `r3_success_after_bruteforce.yml`: a `correlation` block declaring intent;
  the runnable logic is the KQL join or EQL sequence below.

I kept this split because base Sigma matches events well, while windowing and
thresholds behave differently per SIEM.

## 4. KQL implementation

> Sentinel / Log Analytics translation only, not executed in this lab. The
> measured results below come from the Elastic 8.17 rule.

```kql
// Q1 — volume
SecurityEvent
| where EventID == 4625
| summarize Failures = count(), LastFail = max(TimeGenerated),
            SourceIPs = make_set(IpAddress, 5)
        by TargetUserName, bin(TimeGenerated, 10m)
| where Failures >= 5
| order by LastFail desc
```

```kql
// Q3 — success after failures, same account and same source IP
let window = 15m;
let failures = SecurityEvent
    | where EventID == 4625
    | summarize Fails = count(), LastFail = max(TimeGenerated)
        by TargetUserName, IpAddress
    | where Fails >= 5;
SecurityEvent
| where EventID == 4624 and LogonType in (3, 10)
| join kind=inner failures on TargetUserName
| where TimeGenerated between (LastFail .. LastFail + window)
| where IpAddress == IpAddress1
| project TimeGenerated, Computer, TargetUserName, IpAddress, LogonType, Fails, LastFail
```

Elastic equivalent (`../detections/elastic/rules.eql`): a `sequence by
winlog.event_data.TargetUserName, winlog.event_data.IpAddress with maxspan=15m`
of five failures followed by a success with `LogonType in ("3","10")`. The
difference in engine semantics: EQL matches ordered events, while KQL joins
aggregates (see section 7).

**Divergence to note:** both KQL and the tuned EQL rule group by account *and*
source IP. Grouping by account only looked tempting at first, but an RDP
success from the host and SMB failures from the VM never share a source
address, so the sequence missed the chain on 2026-12-05.

## 4.1 Validation record (2026-12-05)

Three runs were captured to compare lockout timing and campaign volume:

| Run | What happened | Gap (last 4625 -> 4624) |
|---|---|---|
| First (7 attempts) | Default lockout policy (10/10/10) locked the account; success only after auto-unlock | **637.58 s** |
| Clean re-run (5 attempts, lockout disabled) | Success 2 seconds after the last failure | **2.109 s** |
| Campaign (8 clusters, 5 accounts) | 8 incidents -> 20 R1 alerts, 4 R3 sequences (3 alert groups) | 8-13 s per cluster |

Measured counts in Elasticsearch:

- R1 (`5 / 10 min`) fired **20 times** across 8 incidents because each incident
  triggered 2-3 bucket re-evaluations.
- R3 produced **28 documents / 4 sequences -> 3 alert groups**: a burst of six
  failures matches two overlapping five-failure windows (starting at attempt 1
  or 2). Suppression collapses them into 3 alert groups, though all 28
  documents stay in the index.
- 0 false positives across the ~2,300 benign noise events generated during the
  campaign.

I kept the lockout run on purpose because it shows that a window shorter than
the lockout period misses the takeover.

Captures: [`r3-before-after-tuning.png`](../screenshots/r3-before-after-tuning.png),
[`r3-suppression-15m.png`](../screenshots/r3-suppression-15m.png),
[`r3-loggontype3-4seq.png`](../screenshots/r3-loggontype3-4seq.png).


## 5. False positives and handling

| Source | Looks like | How to distinguish | Decision |
|---|---|---|---|
| User forgot password after a reset | 5-10 failures then success, one IP | Ticket/HR context, same workstation, normal hours | Do not alert; keep a low-severity record |
| Stale cached credentials on a service account | steady failures every N minutes, no success | `LogonType 5`, service name in `ProcessName` | Tune: exclude that account from R1, keep in R3 |
| Vulnerability scanner | failures spread across many accounts, single scanner IP | IP belongs to the scanner range | Exclude scanner IP from R1; keep for hunting |
| Mobile mail client with old password | `LogonType 3` from cloud range, repeating | Same account, repeated intervals, no success | Ask user to re-authenticate; tune to medium |

One rule of thumb here: **never suppress the 4624 success side.** Losing some
sensitivity on failed logons is manageable; missing the logon after them is
much worse.

## 6. Triage steps (Tier 1)

1. Confirm the burst is real: count 4625 in the window, note `Status` codes.
2. Check whether R3 fired. If yes, treat it as an **account takeover candidate**,
   not just a brute-force attempt.
3. Pivot on the source IP: internal, known VPN exit, or unknown internet?
4. Pivot on the account: any 4624 for that account from a *different* IP in the
   same hour?
5. Check what the session did next: first Sysmon 1 child of the logon, any 4688,
   any new 4698 (scheduled task created).

Decision matrix:

| Situation | Action | Escalation |
|---|---|---|
| Failures only, < 20, single IP, no success | Monitor, notify user | None |
| Failures >= 20, no success, internal IP | Block source, notify user | Tier 2 if source is a server |
| Failures then success, same IP | **Lock account, revoke sessions**, preserve timeline | Tier 2 immediately |
| Success from new country after failures | Treat as credential compromise | Tier 2 + IR on-call |

Never close this as a user typo without checking the 4624 side.

## 7. Known gaps

- Password spray stays below the per-account threshold (one password across many
  accounts). Q1 keeps an IP dimension for hunting, though no spray rule exists
  here.
- Console brute force (`LogonType 2`) is missed because R3 checks only
  `LogonType 3` and `10`.
- Distributed guessing (failures from many IPs, success from a clean IP) fails
  the IP equality check in Q3, leaving only the account threshold.
- A 15-minute window misses slow attempts spaced 20 minutes apart over a day.
- Under the default 10/10/10 lockout policy, the lab takeover arrived 637.58 s
  after the last failure. Any window shorter than 10 minutes would have dropped
  it.
- Sliding-window duplication makes six failures match two overlapping `runs=5`
  sequences, producing 28 documents for 4 sequences. Dashboards should count
  `group.id` instead of raw alert documents.
- Alert suppression on EQL rules is marked Technical Preview in Elastic 8.17, so
  behavior may change across upgrades.

These limits are documented as follow-up tuning notes rather than treated as
solved.
