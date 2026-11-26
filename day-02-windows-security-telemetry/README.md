# Day 2: Windows Security Telemetry

**Date:** 9 October 2026
**Status:** Investigation complete. Some evidence items still to add (see [Open evidence items](#open-evidence-items)).
**Endpoint:** `windows-Soc-Target` (`192.168.235.128`, agent ID `001`)
**Wazuh manager and dashboard:** `192.168.235.130` (addresses changed later; see [IP history](../docs/lab-architecture.md#ip-address-history))
**Index:** `wazuh-alerts-4.x-2026.10.09`

## Objective

Confirm that key Windows Security events are collected and visible in the Wazuh Dashboard, then record what each event shows and any telemetry configuration changes I made.

> **Time note:** `systemTime` values are UTC. The dashboard's `timestamp` column and the screenshots show local time (BST, UTC+1), so a dashboard time of 12:17 corresponds to 11:17 UTC.

## Summary

| Event ID | Description | Wazuh rule | Level | Account | Verdict |
|---|---|---|---|---|---|
| 4624 | Successful logon | 60118 | 3 | `Asha` | Expected interactive logon |
| 4625 | Failed logon | 60122 | 5 | `Asha` | Deliberate wrong-password test |
| 4688 | Process creation | 67027 | 3 | n/a | Needed a config fix before it was collected |
| 4672 | Special privileges assigned | 67028 | 3 | `Asha` | Reviewed, not treated as compromise |

---

## Event 4624: Successful logon

| Field | Value |
|---|---|
| Wazuh rule | `60118`, *Windows Workstation Logon Success* |
| Rule level | 3 |
| Account | `Asha` (domain/workstation `soc-Target`) |
| Logon type | `2`, interactive |
| Source address | `127.0.0.1` (loopback) |
| Process | `C:\Windows\System32\svchost.exe` |
| Observed (UTC) | `2026-10-09T09:45:47.3581717Z` |

![Event 4624 target account and logon IDs in the Wazuh Dashboard](screenshots/day-02-event-4624-logon-success.png)

*The screenshot shows the account block of the event: target user `Asha`, workstation `SOC-TARGET`, subject `SOC-TARGET$` (SID `S-1-5-18`, the machine account that performed the logon), and event ID `4624`.*

**Assessment:** A successful interactive logon by the lab account from the local machine. The loopback address and the other fields do not suggest malicious activity. Wazuh's MITRE mapping is contextual metadata, not proof of an attack.

---

## Event 4625: Failed logon (controlled test)

| Field | Value |
|---|---|
| Wazuh rule | `60122`, *Logon Failure - Unknown user or bad password* |
| Rule level | 5 |
| Account | `Asha` |
| Logon type | `2` |
| Source address | `127.0.0.1` (loopback), port `0` |
| Logon process / package | `User32` / `Negotiate` |
| Status / substatus | `0xc000006d` / `0xc000006a` |
| Observed (UTC) | `2026-10-09T10:23:42.5995177Z` |
| Test | One deliberate incorrect-password attempt against the lab account |

![Event 4625 overview: query, two matching events and logon fields](screenshots/day-02-event-4625-failed-logon-overview.png)

*Overview: the Events view filtered with `data.win.system.eventID:4625` returns two "Logon Failure" alerts. The expanded document shows logon type 2, `127.0.0.1`, `svchost.exe`, and the status codes.*

![Event 4625 subject, target account and status fields](screenshots/day-02-event-4625-failed-logon-status.png)

*Detail: subject `SOC-TARGET$` (the machine account), target user `Asha`, workstation `SOC-TARGET`, status `0xc000006d`, substatus `0xc000006a`.*

**Assessment:** `0xc000006d` is a generic logon failure and `0xc000006a` means the account name was valid but the password was wrong. Both match the deliberate test. This was a lab action, not evidence of an external attack. In a real investigation, one local failure would not matter on its own; I would look for repeated failures, logon type 3 or 10 from a remote address, and a later success.

---

## Event 4688: Process creation

### Configuration fix

Process Creation auditing was initially set to **No Auditing**, so the endpoint was not producing 4688 events at all.

```powershell
# Check current state
auditpol /get /subcategory:"Process Creation"

# Enable success auditing
auditpol /set /subcategory:"Process Creation" /success:enable

# Verify (output showed: Success)
auditpol /get /subcategory:"Process Creation"
```

I then launched `notepad.exe` and confirmed Event 4688 appeared in Windows Event Viewer and then in the Wazuh Dashboard.

### What Wazuh recorded

| Field | Value |
|---|---|
| Wazuh rule | `67027`, *A process was created.* |
| Rule level | 3 |
| Event record ID (example) | `5846` |
| Example new process | `C:\Windows\System32\conhost.exe` |
| Example parent process | `C:\Windows\System32\appidcertstorecheck.exe` |
| Example subject | `NT AUTHORITY\LOCAL SERVICE` (SID `S-1-5-19`) |
| Observed (UTC) | `2026-10-09T11:27:36.2025772Z` |

![Event 4688 events listed in the Wazuh Events view, query on eventID 4688](screenshots/day-02-event-4688-wazuh-process-details.png)

*Query `data.win.system.eventID:4688` returns a stream of "A process was created." alerts for `windows-Soc-Target`. The expanded event shows the new process, parent process and subject account.*

![Event 4688 system fields and message text](screenshots/day-02-event-4688-wazuh-event-fields.png)

*System fields: channel `Security`, computer `soc-Target`, `eventID 4688`, record ID `5846`, provider `Microsoft-Windows-Security-Auditing`.*

![Event 4688 rule metadata showing rule 67027 level 3](screenshots/day-02-event-4688-wazuh-rule-67027.png)

*Rule metadata: `rule.id 67027`, `rule.level 3`, `rule.groups windows, WEF`, `rule.firedtimes 10`.*

**Assessment:** Enabling auditing was the key step. Before the change there was nothing to collect. The three screenshots above show a 4688 event for `conhost.exe` launched by `appidcertstorecheck.exe` under the `LOCAL SERVICE` account. That is background system activity that started appearing once auditing was on, and it is normal Windows behaviour. It is **not** the Notepad test event; see the checklist below.

**Detection value:** With 4688 enabled, Wazuh can see parent-child process chains, which is the basis for spotting things like an Office application spawning a shell. Full command-line capture needs the extra "Include command line in process creation events" policy or Sysmon, which is on the roadmap.

---

## Event 4672: Special privileges assigned to a new logon

| Field | Value |
|---|---|
| Wazuh rule | `67028`, *Special privileges assigned to new logon.* |
| Rule level | 3 |
| Account | `Asha` (SID ends `-1001`, a local user) |
| Computer | `soc-Target` |
| Event record ID | `5767` |
| Subject logon ID | `0xec9d3` |
| Observed (UTC) | `2026-10-09T11:17:51.0705294Z` |
| Wazuh MITRE mapping | T1484, *Domain Policy Modification* (Defense Evasion, Privilege Escalation) |

Privileges assigned to the logon session:

`SeSecurityPrivilege`, `SeTakeOwnershipPrivilege`, `SeLoadDriverPrivilege`, `SeBackupPrivilege`, `SeRestorePrivilege`, `SeDebugPrivilege`, `SeSystemEnvironmentPrivilege`, `SeImpersonatePrivilege`, `SeDelegateSessionUserImpersonatePrivilege`

![Event 4672 agent details and full privilege list](screenshots/day-02-event-4672-privileges.png)

*Agent `windows-Soc-Target` (`192.168.235.128`), subject `Asha`, and the privilege list.*

![Event 4672 system fields](screenshots/day-02-event-4672-system-fields.png)

*System fields: `eventID 4672`, record ID `5767`, provider `Microsoft-Windows-Security-Auditing`, `AUDIT_SUCCESS`, `systemTime 2026-10-09T11:17:51.0705294Z`.*

![Event 4672 rule metadata with MITRE mapping](screenshots/day-02-event-4672-rule-67028-mitre.png)

*Rule metadata: rule `67028`, level 3, MITRE `T1484`.*

**Assessment:** 4672 is logged whenever an account with sensitive privileges logs on. This privilege set is consistent with a local administrator logon, which fits the lab account. `SeDebugPrivilege`, `SeImpersonatePrivilege` and `SeLoadDriverPrivilege` are the ones attackers value most, so on a non-admin account or a service account, this event would deserve follow-up. T1484 is a domain-level technique. This is a standalone workstation in a `WORKGROUP`, and nothing in the event shows a policy change, so the mapping is a loose tag and not a finding.

---

## Day 2 conclusion

All four target event IDs (4624, 4625, 4688, 4672) were found in the Wazuh Dashboard for the Windows lab endpoint.

- A controlled failed-logon test produced Event 4625 with the expected wrong-password status codes.
- Process Creation auditing was found disabled, enabled with `auditpol`, and verified. 4688 events then reached Wazuh.
- The 4672 privilege list was reviewed and judged consistent with a local administrator logon.

These are lab telemetry checks, not proof of an intrusion. Wazuh rule descriptions and MITRE mappings are detection context and need to be validated against the underlying event fields and surrounding activity.

## Open evidence items

- [ ] 4688 for the **Notepad** test in Windows Event Viewer
- [ ] 4688 for the **Notepad** test in Wazuh (filter `data.win.eventdata.newProcessName: *notepad.exe`)
- [ ] 4624 rule metadata screenshot showing rule `60118` and level `3`

The three 4688 screenshots above show background system events that began appearing once auditing was enabled, not the Notepad test itself.

Full write-up as a PDF: [`Day-02-Wazuh-SOC-Lab-Project-Report.pdf`](../reports/Day-02-Wazuh-SOC-Lab-Project-Report.pdf)

## Completion criteria

- [x] Locate Event ID 4624 in Wazuh and interpret the key fields.
- [x] Generate and investigate a controlled Event ID 4625.
- [x] Enable Process Creation auditing and confirm Event ID 4688 reaches Wazuh.
- [x] Locate Event ID 4672 and review the privilege list.
- [x] Record the findings in this document.
- [ ] Add the Notepad-specific 4688 screenshots (open item above).

## Skills demonstrated

Windows Security auditing (`auditpol`) · Event 4624/4625/4672/4688 analysis · Wazuh alert investigation · ATT&CK tag review · telemetry gap diagnosis
