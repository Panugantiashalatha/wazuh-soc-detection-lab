# Day 10 — SOC Investigation Timeline

## Incident overview

- **Source host:** Kali Linux — 192.168.235.131
- **Target host:** Windows 11 SOC Target — 192.168.235.130
- **Monitoring platform:** Wazuh
- **Activity investigated:** TCP reconnaissance against Windows services
- **Date:** 9 November 2026
- **Timezone:** Timestamps below are recorded as displayed by the Windows event log. Timezone conversion has not yet been independently verified.

## Timeline

| Time | Source | Event / observation | Assessment |
|---|---|---|---|
| 16:47:32 | Sysmon Event ID 3 | `wazuh-agent.exe` (PID 5968) connected from 192.168.235.130 to Wazuh manager 192.168.235.129 on TCP 1514. | Expected agent-to-manager communication. |
| 16:47:33–16:47:54 | Windows Security 4624 | Six successful logon events examined in the investigation window. All were Logon Type 5 for `NT AUTHORITY\SYSTEM`. | Service logons; no remote interactive logon was identified in these six records. |
| 16:47:38 | Sysmon Event ID 3 | Windows Defender and `svchost.exe` network activity was recorded. | Background network activity; not attributed to the Kali scan. |
| 16:48:13–16:48:14 | Security 4688 / Sysmon 1 | `wazuh-agent.exe` launched `auditpol.exe` to query Windows audit policy. `conhost.exe` appeared as a child process. | Wazuh agent audit-policy activity, not evidence of Nmap execution on Windows. |
| 16:48:59–16:49:01 | Windows Security 5152 | Inbound TCP packets from 192.168.235.131 to 192.168.235.130 were blocked. Destination ports included 135, 139, 445, 3389 and 5985. | Direct evidence of blocked traffic from Kali to the Windows target. |
| 16:49:01.855 | Wazuh archive | Event ID 5152 from agent `windows-Soc-Target` was present in `archives.json`. | Confirms Wazuh received the Windows firewall event. |
| 16:49 (alert time to be confirmed) | Wazuh alerts | Event ID 5152 generated Rule ID 60104, Level 5, description `Windows audit failure event`. | Generic Windows audit-failure alert; not a dedicated port-scan rule. |
| 16:49:06 | Sysmon Event ID 3 | Edge made outbound connections to 35.190.80.1:443 and 8.8.4.4:443. | Not associated with the Kali source IP in the displayed records. |
| 16:57–16:59 | Sysmon process events | Windows maintenance, update, Copilot installer and related processes were observed. | No demonstrated follow-on compromise in the displayed events. |

## Investigation notes

- The Nmap scan was executed from Kali, not from the Windows target.
- Windows Event ID 5152 records show that Windows Filtering Platform blocked packets from Kali.
- The five destination ports correspond to the ports included in the Nmap scan.
- Sysmon Event ID 3 records displayed during the investigated window did not show a connection involving Kali's IP address.
- The six examined Event ID 4624 records were SYSTEM service logons (Logon Type 5).
- No successful access, exploitation or compromise has been demonstrated by the evidence collected.

## Limitations

- The investigation covers selected event IDs and time windows, not every event on the endpoint.
- The displayed Sysmon network events do not represent every inbound packet or blocked connection.
- Event ID 5152 identifies blocked packets; it does not independently prove that a service was exploitable or that access succeeded.
- Wazuh Rule 60104 is a generic Windows audit-failure rule.
- Historical Wazuh archive buffer warnings mean some earlier event loss is possible.
- The timezone used for the displayed timestamps still needs confirmation before final UTC normalisation.

## Evidence references

See `evidence.md` for the event details and supporting evidence checklist.
See `findings.md` for the investigation assessment.
