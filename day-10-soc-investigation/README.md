# Day 10: SOC Investigation, Blocked Reconnaissance

**Date:** 9 November 2026 · **Status:** Complete. Evidence screenshots still to add (see [Evidence status](#evidence-status)).

**Trigger:** the Day 9 alert, Wazuh rule 60104 (level 5, "Windows audit failure event"), raised from Security Event 5152 on `windows-Soc-Target`.

**Question:** did the Nmap scan from Kali result in access to, or compromise of, the Windows target?

## Answer

**Blocked reconnaissance. No successful exploitation, unauthorised access or compromise was demonstrated by the evidence examined.**

## What the evidence showed

| Check | Finding |
|---|---|
| Source of the scan | Kali `192.168.235.131`: `sudo nmap -sT -Pn -p 135,139,445,3389,5985 192.168.235.130`. All five ports reported `filtered` (blocked, not proven closed) |
| Windows Firewall | Security Event **5152**, inbound TCP from `.131` to `.130` on ports 135, 139, 445, 3389, 5985, 16:48:59 to 16:49:01 |
| Wazuh collection | The 5152 event is in `archives.json` at 16:49:01.855. It raised **rule 60104**, a generic audit-failure rule, not a port-scan detection |
| Logons | Six Event 4624 records examined (16:47 to 16:48): all Logon Type 5, `NT AUTHORITY\SYSTEM`. No remote interactive or network logon found |
| Processes | Sysmon Event 1 shows `auditpol.exe` launched by `wazuh-agent.exe` (agent checking audit policy). **No Nmap process on the target** |
| Network (Sysmon) | Sysmon Event 3 in the window shows no connection involving the Kali IP. The scan is evidenced by 5152, not Sysmon |

## Timeline (key events)

| Time | Event |
|---|---|
| 16:48:13 to 16:48:14 | `wazuh-agent.exe` runs `auditpol.exe` (not related to the scan) |
| 16:48:59 to 16:49:01 | Event 5152: Kali packets blocked on the five scanned ports |
| 16:49:01.855 | 5152 present in the Wazuh archive |
| 16:49 | Rule 60104 alert (exact alert time to be confirmed) |
| 16:57 to 16:59 | Windows maintenance and update processes; no follow-on compromise seen |

Full table with sources and assessments: [`docs/timeline.md`](docs/timeline.md).

**Timestamps:** shown as the Windows event log displays them. They line up with the UTC archive timestamp (`16:49:01.855+0000`), but the VM's timezone setting was not explicitly checked. Confirm before using in an external report.

## Recommended improvements

1. Build a dedicated Wazuh detection for repeated inbound blocked connections (see the [proposed rule](../detections/proposed/portscan-rule.xml), untested).
2. Monitor Security Events 5152 and 5157.
3. Review agent buffer capacity and event ingestion.
4. Improve correlation between firewall and Sysmon telemetry.
5. Preserve timestamps and supporting evidence for future investigations.

## Limitations

- Selected event IDs and time windows were examined, not every event on the endpoint.
- Event 5152 proves packet blocking, not an attempted or successful compromise.
- Wazuh archive buffer warnings mean some historical events may be missing.
- The six 4624 records do not prove that no other user activity occurred.

## Evidence status

| Evidence | Status |
|---|---|
| Written timeline, findings and evidence notes | [`docs/`](docs/) |
| `WazuhSvc` Running on the Windows target | Captured: `screenshots/05-wazuh-agent-service-running.png` |
| Event 5152 from the Kali source in Event Viewer or Wazuh Discover | **To capture** (filter `data.win.eventdata.sourceAddress:192.168.235.131`) |
| Sysmon Event 1 `auditpol.exe` with parent `wazuh-agent.exe` | **To capture** |
| Event 4624 Logon Type 5 records | **To capture** |

The Event Viewer and Discover captures are what would turn these findings from "recorded" into "shown".

## Documents

- [`docs/evidence.md`](docs/evidence.md): observations by source
- [`docs/findings.md`](docs/findings.md): findings, impact, limitations, recommendations
- [`docs/timeline.md`](docs/timeline.md): incident timeline

## Skills demonstrated

Alert triage · incident timeline construction · multi-source correlation (Windows Security, Sysmon, Wazuh archive and alerts) · separating blocked activity from compromise · writing limitations alongside findings
