# Day 9 Report: Controlled Network Reconnaissance and Detection Using Wazuh

**Project:** Windows SOC Home Lab | **Date:** 9 November 2026 | **Author:** Asha Latha Panuganti

## 1. Objective

Run controlled reconnaissance from Kali Linux against a Windows 11 endpoint and establish whether Wazuh can record, collect and alert on it.

```
Kali Linux → Windows Firewall → Windows Security log → Wazuh agent → Wazuh manager → Wazuh dashboard
```

The aim was to understand how suspicious network activity becomes endpoint telemetry, and how an analyst investigates it in a central platform.

## 2. Environment

| Component | Configuration |
|---|---|
| Attacker | Kali Linux, `192.168.235.131` |
| Target | Windows 11, `192.168.235.130` |
| Monitoring server | Ubuntu, `192.168.235.129` |
| SIEM | Wazuh 4.14.8 |
| Agent | `windows-Soc-Target`, ID `001` |
| Virtualisation and network | VMware Workstation, NAT |

## 3. Connectivity checks

From Kali I pinged the Windows and Ubuntu hosts, and checked Windows to Kali and Windows to the manager. Kali could not ping Windows at first, so I enabled the inbound ICMPv4 Echo Request firewall rule and retested. Connectivity then worked in both directions.

*Note:* enabling ICMP was a connectivity test. It is not needed for Nmap TCP scanning.

## 4. Enabling firewall audit logging

By default Windows does not log most dropped packets. I enabled failure auditing for the Windows Filtering Platform:

```powershell
# Windows 11, PowerShell as Administrator
auditpol /set /subcategory:"Filtering Platform Packet Drop" /success:disable /failure:enable
```

A blocked inbound packet can now produce Security **Event ID 5152** ("The Windows Filtering Platform has blocked a packet"), which records source and destination address and port, protocol, direction and filter information.

## 5. The scan

```bash
# Kali
sudo nmap -sT -Pn -p 135,139,445,3389,5985 192.168.235.130
```

| Option | Purpose |
|---|---|
| `-sT` | TCP connect scan (full handshake attempts; no raw-packet privileges needed, though run with `sudo` here) |
| `-Pn` | Skip host discovery; treat the target as up |
| `-p` | The five ports below |

| Port | Service |
|---|---|
| 135 | Microsoft RPC |
| 139 | NetBIOS Session Service |
| 445 | SMB |
| 3389 | RDP |
| 5985 | WinRM (HTTP) |

![Nmap scan, 16:48 GMT](../screenshots/01-kali-nmap-scan-1648.png)

All five ports returned `filtered`: Nmap received no answer, so it could not tell open from closed. That result alone does not say *who* dropped the packets, so I checked the Windows Security log.

Earlier runs of the same scan, from when I was establishing the firewall behaviour:

![Earlier scans](../screenshots/02-kali-earlier-scans-1452-1455.png)
![Later scans](../screenshots/03-kali-scans-1455-1528.png)

## 6. Windows Security events

```powershell
Get-WinEvent -FilterHashtable @{
    LogName   = 'Security'
    Id        = 5152
    StartTime = (Get-Date).AddMinutes(-5)
} -MaxEvents 10 | Format-List TimeCreated, Id, Message
```

The records showed source `192.168.235.131`, destination `192.168.235.130`, destination ports 135, 139, 445, 3389 and 5985, protocol 6 (TCP), direction inbound, packet blocked. Windows was therefore recording the blocked scan traffic. (This was observed in the terminal; a screenshot is still to be added. See the README's evidence status.)

## 7. Collection gap: Wazuh was excluding Event 5152

The agent's Security channel query in `C:\Program Files (x86)\ossec-agent\ossec.conf` contained an exclusion, `EventID != 5152`. The event existed on the host but was never forwarded.

![ossec.conf localfile blocks](../screenshots/04-agent-ossec-conf-localfile.png)

*What the screenshot shows:* the `<localfile>` entries, including the Security channel on `eventchannel` and the Sysmon operational log. The XPath `<query>` that held the exclusion is not in this capture.

**Fix:** removed `EventID != 5152` from the Security query, kept the other exclusions (including 5157), and restarted the agent:

```powershell
Start-Service -Name WazuhSvc
Get-Service  -Name WazuhSvc     # Running
```

## 8. Verifying ingestion on the manager

Archived events live in `/var/ossec/logs/archives/archives.json` (archiving must be enabled).

First attempt:

```bash
sudo jq -c 'select(.agent.name == "windows-Soc-Target" and .data.win.system.eventID == "5152") | {timestamp, agent, eventID: .data.win.system.eventID, channel: .data.win.system.channel, message: .data.win.system.message}' /var/ossec/logs/archives/archives.json | tail -n 10
```

It failed: `jq: parse error: Invalid numeric literal at line 123, column 2473`. One archive line was not valid JSON. Reading line by line and skipping bad lines fixed it:

```bash
sudo jq -R 'fromjson? | select(.agent.name == "windows-Soc-Target" and .data.win.system.eventID == "5152") | {timestamp, agent, eventID: .data.win.system.eventID, channel: .data.win.system.channel, message: .data.win.system.message}' /var/ossec/logs/archives/archives.json | tail -n 10
```

One archived event matched the scan:

| Field | Value |
|---|---|
| Timestamp | `2026-11-09T16:49:01.855+0000` |
| Agent | `001` / `windows-Soc-Target` |
| Source IP | `192.168.235.131` |
| Destination IP / port | `192.168.235.130` / `139` |
| Protocol | `6` (TCP) |
| Event ID / channel | `5152` / `Security` |

Wazuh received and archived the firewall event. (Terminal-verified; no screenshot yet.)

## 9. Verifying the alert

Collection is not detection, so I checked `alerts.json` separately:

```bash
sudo jq -R 'fromjson? | select(.agent.name == "windows-Soc-Target" and .data.win.system.eventID == "5152") | {timestamp, agent, eventID: .data.win.system.eventID, rule: .rule}' /var/ossec/logs/alerts/alerts.json | tail -n 30
```

| Field | Result |
|---|---|
| Rule ID | `60104` |
| Description | Windows audit failure event |
| Level | 5 |
| Groups | `windows`, `windows_security` |
| `firedtimes` | 14 when first checked in the terminal; 32 on the alert I opened later in the dashboard |

Rule 60104 is a **general** audit-failure rule. It caught the event but is not a port-scan detection. `firedtimes` is a running counter for the rule across all matching events, so it is not a count of scanned ports or attacks. The two figures differ because the counter kept rising as more events (including background noise, see section 10) matched.

## 10. Dashboard verification

Threat Hunting, query:

```text
agent.name:"windows-Soc-Target" AND data.win.system.eventID:5152
```

Last 24 hours returned 48 hits, all `Windows audit failure event`, rule 60104, level 5.

![Threat Hunting, 48 hits](../screenshots/07-dashboard-5152-query-48-hits.png)

Alert details, showing decoder `windows_eventchannel`, groups, level and rule metadata:

![Rule 60104 details](../screenshots/08-alert-rule-60104-details.png)

System fields of an event, confirming Security channel, `AUDIT_FAILURE` and the WFP message:

![Event 5152 message](../screenshots/09-event-5152-message-fields.png)

### What the event I opened actually was

The event opened in the dashboard was **not** the Nmap scan. Its network fields show:

| Field | Value |
|---|---|
| `sourceAddress` | `192.168.235.1` (the VMware host-side adapter) |
| `destAddress` / `destPort` | `239.255.255.250` / `1900` |
| `protocol` | `17` (UDP) |
| `application` | `\device\harddiskvolume3\windows\system32\svchost.exe` |
| `direction` | `%%14592` (inbound) |

That is SSDP (UPnP) multicast discovery being dropped by the firewall, which is ordinary background noise.

![Event 5152 network fields](../screenshots/10-event-5152-network-fields-ssdp.png)

So the dashboard screenshots prove the pipeline end to end (Windows → Wazuh → rule 60104 → analyst view), but a Kali-sourced event still needs its own capture. The filter to find it is `data.win.eventdata.sourceAddress:192.168.235.131`. The lesson is covered in [detection-notes.md](detection-notes.md): an unfiltered 5152 search is mostly noise.

## 11. Infrastructure problems

Full detail in [troubleshooting.md](troubleshooting.md). Summary: firewall blocking scans (diagnosed, not disabled), agent service not restarting cleanly, indexer and manager start-up timeouts (systemd override), and the malformed archive line.

Manager service health, checked over SSH:

![wazuh-dashboard running](../screenshots/06-manager-dashboard-service-active.png)

## 12. Correlation

| Stage | Action | Evidence |
|---|---|---|
| 1 | Kali scans five ports | Nmap output (01) |
| 2 | Windows receives inbound TCP | Event fields |
| 3 | Windows firewall drops packets | Security Event 5152 |
| 4 | Agent collects event | Agent `001`, after the XPath fix |
| 5 | Manager archives it | `archives.json` record, 16:49:01 |
| 6 | Rule fires | 60104, level 5 (07, 08) |
| 7 | Analyst reviews | Threat Hunting dashboard |

## 13. Findings

1. Reconnaissance produces endpoint telemetry even when every probe is blocked.
2. The Windows Filtering Platform records those blocks, but only after auditing is enabled.
3. Event 5152 carries what an investigator needs: source, destination, port, protocol, direction.
4. A SIEM is only as good as its collection filters; here an exclusion silently hid the evidence.
5. Wazuh raised an alert from the audit event, and the dashboard supports investigation.

## 14. Limitations

- Blocked reconnaissance only. No exploitation or access.
- Rule 60104 is generic; no dedicated scan detection exists yet.
- No Sysmon event was established for this scan.
- Earlier archive-buffer warnings mean some historical events may be missing.
- The Kali-source Event 5152, the archive record and a Kali-filtered dashboard view are not yet screenshotted.
- Startup-timeout overrides give services more time; they do not diagnose why they were slow.

## 15. Conclusion

The blocked-reconnaissance detection chain works: Windows Firewall dropped the Nmap probes, Event 5152 recorded them, Wazuh collected them once the agent filter was corrected, and rule 60104 alerted. The most useful result was the failure rather than the success: the pipeline looked healthy while an exclusion was hiding the evidence.

**Next (Day 10):** SOC investigation: correlate events and build an incident timeline.
