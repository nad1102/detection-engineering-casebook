# 01 — Brute force followed by a successful logon

| | |
|---|---|
| **ATT&CK** | T1110.001 — Password Guessing |
| **Scenario** | Repeated failed logons against one account, followed by a success from the same source |
| **Rule** | R1 (volume), R3 (success after failures) |
| **Query** | Q1, Q3 |
| **Sigma** | [`r1_bruteforce_failed_logons.yml`](../detections/sigma/r1_bruteforce_failed_logons.yml), [`r3_success_after_bruteforce.yml`](../detections/sigma/r3_success_after_bruteforce.yml) |
| **Status** | **Validated** — executed against lab telemetry (2026-12-05) |
| **Last updated** | 2026-12-05 |
| **Rule IDs** | R1 `1d4ca631-34da-443e-a185-02c650a1192c` (threshold) · R3 `22e587a8-3dd9-4b45-8d88-85888ab6dc49` (EQL sequence) |

---

## 1. Technique and attacker intent

Password guessing against a known account is the cheapest way into a Windows
estate: no exploit, no malware, no user interaction. The attacker either sprays
one password across many accounts (low volume everywhere) or hammers one account
with a wordlist (high volume in one place).

What success looks like from the defender's side is not the failures — it is the
**first 4624 from the same source immediately after the failures**. Failures
alone are noise; the transition is the incident.

Detection therefore has two halves that must be read together:

- **R1** answers "is someone guessing?"
- **R3** answers "did they get in?"

## 2. Telemetry required

| Source | Event ID | Fields that matter |
|---|---|---|
| Security log | 4625 | `TargetUserName`, `IpAddress`, `LogonType`, `Status`/`SubStatus`, `WorkstationName`, `Computer` |
| Security log | 4624 | `TargetUserName`, `IpAddress`, `LogonType` (2 console, 3 network, 10 RDP), `LogonProcessName` |
| Sysmon (optional) | 1 | Correlate a successful logon with the first process spawned under it |

Sub-status codes worth knowing at triage time:

- `0xC000006A` — wrong password (real guessing)
- `0xC0000064` — account does not exist (enumeration)
- `0xC0000234` — account locked out
- `0xC0000072` — account disabled

## 3. Sigma rule

Base selection only — Sigma has no portable threshold syntax, so the count lives
in the SIEM layer. Two files:

- `r1_bruteforce_failed_logons.yml` — event selection for 4625.
- `r3_success_after_bruteforce.yml` — a `correlation` block declaring the
  intent; the executable logic is the KQL join / EQL sequence below.

> This split is deliberate and is the main lesson of this entry: **Sigma
> describes what to match, not how to window it.**

## 4. KQL implementation

> Sentinel / Log Analytics translation only — not executed in this lab. The
> measured validation below used the Elastic 8.17 rule, not this KQL.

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
semantic difference: EQL matches ordered events, KQL joins aggregates — same
intent, two different failure modes (see section 7).

**Divergence to document:** KQL groups by account *and* IP, EQL groups by
account *and* IP as well after tuning. Grouping by account only proved too
noisy: an RDP success from the host and SMB failures from the VM never share a
source address, so the sequence silently never fired (observed on 2026-12-05).

## 4.1 Validation record (2026-12-05)

Three runs were captured, and the difference between them is the point of this
entry:

| Run | What happened | Gap (last 4625 → 4624) |
|---|---|---|
| First (7 attempts) | Default lockout policy (10/10/10) locked the account; success only after auto-unlock | **637.58 s** |
| Clean re-run (5 attempts, lockout disabled) | Success 2 seconds after the last failure | **2.109 s** |
| Campaign (8 clusters, 5 accounts) | 8 incidents → 20 R1 alerts, 4 R3 sequences (3 alert groups) | 8–13 s per cluster |

Numbers measured in Elasticsearch, not estimated:

- R1 threshold `5 / 10 min` fired **20 times** for 8 incidents — every incident
  produced 2–3 alerts because the threshold re-evaluates per bucket.
- R3 produced **28 documents / 4 sequences → 3 alert groups**: a burst of six
  failures can match two sequences (the five-failure window can start at
  attempt 1 or 2), and alert suppression groups them, but the documents remain.
- 0 false positives from the ~2,300 benign noise events generated during the
  campaign. R1 stayed quiet on normal logons.

The lockout run is kept in the index on purpose: it proves that a rule window
shorter than the lockout duration would have missed the takeover entirely.

Captures: [`r3-before-after-tuning.png`](../screenshots/r3-before-after-tuning.png),
[`r3-suppression-15m.png`](../screenshots/r3-suppression-15m.png),
[`r3-loggontype3-4seq.png`](../screenshots/r3-loggontype3-4seq.png).


## 5. False positives and handling

| Source | Looks like | How to distinguish | Decision |
|---|---|---|---|
| User forgot password after a reset | 5–10 failures then success, one IP | Ticket/HR context, same workstation, normal hours | Do not alert; keep a low-severity record |
| Stale cached credentials on a service account | steady failures every N minutes, no success | `LogonType 5`, service name in `ProcessName` | Tune: exclude that account from R1, keep in R3 |
| Vulnerability scanner | failures spread across many accounts, single scanner IP | IP belongs to the scanner range | Exclude scanner IP from R1; keep for hunting |
| Mobile mail client with old password | `LogonType 3` from cloud range, repeating | Same account, repeated intervals, no success | Ask user to re-authenticate; tune to medium |

Tuning principle used here: **never suppress the 4624 success side.** It is
acceptable to lose sensitivity on failures; it is not acceptable to miss the
logon that follows them.

## 6. Triage steps (Tier 1)

1. Confirm the burst is real: count 4625 in the window, note `Status` codes.
2. Check whether R3 fired. If yes, this is an **account takeover candidate**, not
   a brute-force attempt.
3. Pivot on the source IP: is it internal, a known VPN exit, or unknown internet?
4. Pivot on the account: any 4624 for that account from a *different* IP in the
   same hour?
5. Check what the session did next: first Sysmon 1 child of the logon, any 4688,
   any new 4698 (scheduled task created).

Decision matrix:

| Situation | Action | Escalation |
|---|---|---|
| Failures only, < 20, single IP, no success | Monitor, notify user | None |
| Failures ≥ 20, no success, internal IP | Block source, notify user | Tier 2 if source is a server |
| Failures then success, same IP | **Lock account, revoke sessions**, preserve timeline | Tier 2 immediately |
| Success from new country after failures | Treat as credential compromise | Tier 2 + IR on-call |

Never close this as "user typo" without checking the 4624 side.

## 7. Known gaps

1. **Password spray** — one password against many accounts stays below the
   per-account threshold. Q1 keeps an IP dimension for this; no rule yet.
2. **Console brute force** — R3 only looks at `LogonType 3` and `10`. A local
   attack producing `LogonType 2` success is missed.
3. **Distributed guessing** — failures from many IPs, success from a clean one.
   The IP equality test in Q3 will not match; only the account-level threshold
   survives.
4. **Timing** — a 15-minute window misses slow attacks (one attempt every
   20 minutes for a day).
5. **Lockout interplay** — with the default 10/10/10 policy, the successful
   logon arrives 637.58 s after the last failure in the lab. Any rule window
   shorter than the lockout duration (10 minutes) would miss the takeover.
   This was measured, not assumed: the first run of the scenario produced
   exactly that gap.
6. **Sliding-window duplication** — a burst of six failures matches two
   sequences (`runs=5` can start at attempt 1 or 2), producing 28 documents for
   4 sequences. Alert suppression collapses them by user, but the document
   count overstates incidents; dashboards must count `group.id`.
7. **Suppression is a preview feature** — Elastic 8.17 marks alert suppression
   on EQL rules as Technical Preview; behaviour may change on upgrade.

These are accepted gaps for a Tier 1 lab rule; each is the subject of a tuning
note in the repository, not a silent omission.
