# Day 9: Controlled Reconnaissance and Detection

**Date:** 9 November 2026

I ran a controlled Nmap scan from Kali Linux against a Windows 11 endpoint and traced it through the whole detection chain: **Windows Firewall → Security Event 5152 → Wazuh agent → manager archive → alert → dashboard**. Along the way I found and fixed a real collection gap (the agent was excluding the very event I needed).

> **Status:** Complete for the Windows Firewall → Wazuh chain. One piece of evidence is still to be captured (see [Evidence status](#evidence-status)). Part of a 14-day Windows SOC home lab series.

**Docs:** [Full report](docs/day-09-report.md) | [Troubleshooting log](docs/troubleshooting.md) | [Detection notes and next steps](docs/detection-notes.md) | [Proposed rule (untested)](../detections/proposed/README.md)

## Result in one paragraph

An Nmap TCP connect scan of five common Windows ports (135, 139, 445, 3389, 5985) came back `filtered`, which on its own does not say *why*. Windows Filtering Platform auditing showed the packets were dropped by the host firewall (Security Event **5152**). The Wazuh agent was configured to exclude that event ID, so nothing reached the SIEM until I corrected the agent's XPath filter. After the fix, the manager archived the event and raised **rule 60104** (level 5, "Windows audit failure event"). No exploitation was attempted or achieved; this is blocked reconnaissance only.

## Skills demonstrated

| Skill | Evidence |
|---|---|
| Controlled attack simulation and scoping | Nmap `-sT -Pn` against five named ports, own lab only |
| Endpoint telemetry engineering | Enabled `Filtering Platform Packet Drop` auditing with `auditpol` |
| SIEM pipeline troubleshooting | Found the `EventID != 5152` exclusion in the agent's `ossec.conf` and removed it |
| Log analysis at the source | `jq -R 'fromjson?'` to read `archives.json` despite a malformed line |
| Honest detection assessment | Rule 60104 is a generic audit-failure rule, not a port-scan detection |
| Service operations | Raised systemd start timeouts for `wazuh-indexer` and `wazuh-manager` |

## Lab environment

| Role | Host | IP |
|---|---|---|
| Attacker | Kali Linux | `192.168.235.131` |
| Target and Wazuh agent (`windows-Soc-Target`, ID `001`) | Windows 11 | `192.168.235.130` |
| Wazuh manager, indexer, dashboard (4.14.8) | Ubuntu | `192.168.235.129` |

VMware Workstation, one NAT network. The scan never left the lab.

## Attack-to-detection chain

```
Kali (Nmap -sT)
   │  TCP SYNs to 135, 139, 445, 3389, 5985
   ▼
Windows Firewall (WFP) ── drops packets ──► Security Event 5152 (audit failure)
   ▼
Wazuh agent (EventChannel, Security log)
   ▼
Wazuh manager ── archives.json ──► alerts.json (rule 60104, level 5)
   ▼
Wazuh dashboard (Threat Hunting)
```

## Evidence

### 1. The scan

The scan that lines up with the archived event (16:48 GMT; archived event at 16:49:01 UTC). All five ports `filtered`.

![Nmap scan at 16:48](screenshots/01-kali-nmap-scan-1648.png)

Earlier runs of the same scan while I was working out the connectivity and firewall behaviour:

![Earlier scans 14:52 and 14:55](screenshots/02-kali-earlier-scans-1452-1455.png)
![Scans at 14:55 and 15:28](screenshots/03-kali-scans-1455-1528.png)

### 2. The collection gap

The agent's `ossec.conf` collects the Security channel over `eventchannel`. The Security block also carried a query that excluded Event 5152; removing that exclusion is what let the events through. (This screenshot shows the `<localfile>` blocks, not the XPath query itself.)

![ossec.conf localfile entries](screenshots/04-agent-ossec-conf-localfile.png)

### 3. Manager and dashboard

The dashboard service on the Ubuntu manager, confirmed running over SSH:

![wazuh-dashboard active](screenshots/06-manager-dashboard-service-active.png)

Threat Hunting, query `agent.name:"windows-Soc-Target" AND data.win.system.eventID:5152`, 48 hits in 24 hours, all rule 60104:

![Dashboard 5152 query](screenshots/07-dashboard-5152-query-48-hits.png)

Alert detail: rule 60104, level 5, groups `windows, windows_security`, decoder `windows_eventchannel`:

![Rule 60104 details](screenshots/08-alert-rule-60104-details.png)

Event 5152 message and system fields (`AUDIT_FAILURE`, provider `Microsoft-Windows-Security-Auditing`):

![Event 5152 message](screenshots/09-event-5152-message-fields.png)

### 4. A lesson about noise

Event details for one of the 48 hits. Source `192.168.235.1`, destination `239.255.255.250:1900`, protocol 17 (UDP), process `svchost.exe`. This is ordinary **SSDP multicast discovery** being dropped by the firewall, not the Nmap scan.

![Event 5152 network fields](screenshots/10-event-5152-network-fields-ssdp.png)

That matters for the analysis: a broad `eventID:5152` search mixes background noise with the scan, and so does the rule's fired-times counter. A real analyst filters on the source address. See [detection notes](docs/detection-notes.md).

### Screenshot 05

[A wrong-shell mistake](screenshots/05-wrong-shell-powershell-on-kali.png): I pasted a PowerShell `Get-WinEvent` command into the Kali terminal, where it failed with a zsh parse error. The command belongs on the Windows host. Kept as an honest record; see the [troubleshooting log](docs/troubleshooting.md).

## Evidence status

| Evidence | Status |
|---|---|
| Nmap command and result | Captured (01-03) |
| Agent configuration | Partly captured (04 shows `<localfile>` blocks; XPath exclusion not shown) |
| Manager service health | Captured (06) |
| Rule 60104 alert in dashboard | Captured (07, 08) |
| Windows Event 5152 **from the Kali source IP** in Event Viewer / `Get-WinEvent` | **Not yet captured** |
| Archive record (`archives.json`, dest port 139, 16:49:01) | **Not yet captured** (verified in the terminal, no screenshot) |
| Dashboard event whose `sourceAddress` is `192.168.235.131` | **Not yet captured.** Screenshots 09-10 show SSDP noise instead |

The report's text states the Kali-source result as observed in the terminal. The screenshots in this repo support the pipeline and the rule, not yet the Kali-specific event. To close the gap, query `data.win.eventdata.sourceAddress:192.168.235.131` in Threat Hunting, rerun the scan if the window has passed, and add the screenshot as `screenshots/11-...`.

## What this does not show

- No exploitation or access to the target; the firewall blocked everything.
- Rule 60104 is generic. This lab has **no dedicated port-scan detection** yet (a proposal is in [detections/proposed](../detections/proposed/)).
- No Sysmon event was established for this scan.
- Earlier archive-buffer warnings mean some historical events may have been lost, so I do not claim loss-free collection.

## Scope and safety

Own lab only: three VMs on a private NAT network. No third-party systems were scanned.
