# Day 4: Wazuh Troubleshooting and Telemetry Validation

> **Date:** 29 October 2026 · **Status:** Completed. Agent restored and Sysmon telemetry confirmed.
> **Root cause:** Not conclusively established (see [Limitations](#7-findings-and-limitations)).

---

## 1. Objective

Investigate a Wazuh agent connectivity failure, restore the manager components that had stopped, and verify end to end that Windows Sysmon events reach the Wazuh archives.

---

## 2. Lab Environment

| Component | Detail |
|---|---|
| SIEM | Wazuh 4.14.8 (all-in-one: manager, indexer, dashboard) |
| Server OS | Ubuntu Linux (`ubutun`) |
| Server IP | `192.168.235.129` |
| Endpoint | Windows 11 (`soc-Target`) |
| Wazuh agent | `windows-Soc-Target`, Agent ID `001` |
| Telemetry source | `Microsoft-Windows-Sysmon/Operational` |
| Agent and manager communication | TCP `1514` |

```
┌──────────────────────────┐        TCP 1514        ┌──────────────────────────────┐
│ Windows 11 (soc-Target)  │ ─────────────────────▶ │ Ubuntu Wazuh server          │
│ Sysmon + Wazuh agent 001 │                        │ 192.168.235.129              │
└──────────────────────────┘                        │ remoted → analysisd → archives│
                                                    └──────────────────────────────┘
```

---

## 3. Issue Observed

| Symptom | Where it was observed |
|---|---|
| Agent `001` showed as **Disconnected** | `agent_control -lc` on the manager |
| `wazuh-remoted` and `wazuh-logcollector` were **not running** | `wazuh-control status` |
| Nothing was listening on TCP `1514` | `ss -lntp` |
| "Connection refused" errors | Windows agent log (`ossec.log`) |
| Duplicate agent name message during enrollment | Windows agent log |

The `wazuh-manager` service reported itself as running, but the components that receive agent traffic were down. Agents therefore could not connect, even though the service looked healthy at first glance.

---

## 4. Troubleshooting Approach

I worked from the endpoint back to the server, checking each layer before moving on to the next.

| # | Check | Command or location | Result |
|---|---|---|---|
| 1 | Agent registration and status | `sudo /var/ossec/bin/agent_control -lc` | Agent `001` disconnected |
| 2 | Windows agent service | `services.msc` / `Get-Service WazuhSvc` | Running |
| 3 | Agent manager address | `C:\Program Files (x86)\ossec-agent\ossec.conf` → `<address>` | Incorrect; changed to the Ubuntu server IP |
| 4 | Manager listener configuration | `/var/ossec/etc/ossec.conf` → `<remote>` block | TCP `1514` configured |
| 5 | Configuration syntax | `sudo /var/ossec/bin/wazuh-analysisd -t` (and related daemon tests) | No errors reported |
| 6 | Manager logs | `/var/ossec/logs/ossec.log` | No relevant configuration errors |
| 7 | Kernel OOM or process kill | `dmesg` / `journalctl -k` searched for out-of-memory and killed-process entries | No matching evidence |
| 8 | Remediation | `sudo systemctl restart wazuh-manager` | Components restored |
| 9 | Re-validation | Status, listener, agent list, archives | All checks passed (Section 5) |

**About the duplicate-name message:** this appears when an agent tries to re-enrol under a name the manager already has registered. The existing registration (ID `001`) was kept, so no duplicate agent was created.

---

## 5. Validation Results

### 5.1 Manager components running

```bash
sudo /var/ossec/bin/wazuh-control status
```

`wazuh-remoted`, `wazuh-logcollector`, `wazuh-analysisd`, `wazuh-db`, `wazuh-authd`, `wazuh-execd` and `wazuh-apid` are all running.

![Wazuh manager services](screenshots/day4-wazuh-services.png)

> **Note:** `wazuh-clusterd`, `wazuh-maild`, `wazuh-agentlessd`, `wazuh-integratord` and `wazuh-csyslogd` show as *not running*. This is **expected**. These modules are off by default and are not configured in this lab (no cluster, email alerting, agentless monitoring, external integrations or syslog forwarding). `wazuh-integratord` will start once the VirusTotal integration is added in a later phase.

### 5.2 Receiver listening on TCP 1514

```bash
sudo ss -lntp | grep ':1514'
```

`wazuh-remoted` is bound to `0.0.0.0:1514`, so it accepts agent connections on all interfaces.

![Port 1514 listening](screenshots/day4-port-1514-listening.png)

### 5.3 Agent connectivity restored

```bash
sudo /var/ossec/bin/agent_control -lc
```

Agent `001` (`windows-Soc-Target`) is **Active**.

![Agent active](screenshots/day4-agent-active.png)

### 5.4 Server address confirmed

```bash
hostname -I
```

This confirms the manager IP (`192.168.235.129`) that the Windows agent is configured to report to.

![Server IP](screenshots/day4-server-ip.png)

### 5.5 Raw Sysmon telemetry in archives

```bash
sudo tail -n 3 /var/ossec/logs/archives/archives.json \
  | grep -o '"timestamp":"[^"]*"\|"name":"windows-Soc-Target"\|"providerName":"Microsoft-Windows-Sysmon"\|"eventID":"[^"]*"'
```

Recent archive records contain:
- agent name `windows-Soc-Target`
- provider `Microsoft-Windows-Sysmon`
- Event ID `12` (registry object created or deleted)
- timestamps from `2026-10-29T13:04:33Z`, recorded after the restart

![Sysmon events in archives](screenshots/day4-sysmon-archives.png)

---

## 6. Evidence Index

| File | Proves |
|---|---|
| `day4-wazuh-services.png` | Manager components running after remediation |
| `day4-port-1514-listening.png` | `wazuh-remoted` listening on TCP 1514 |
| `day4-agent-active.png` | Agent `001` reported Active |
| `day4-server-ip.png` | Manager IP matches the agent's configured address |
| `day4-sysmon-archives.png` | Raw Sysmon events received and archived |

---

## 7. Findings and Limitations

**Findings**
- Restarting `wazuh-manager` brought back `wazuh-remoted` and `wazuh-logcollector`, which reopened TCP `1514`.
- After the agent's manager address was corrected and the receiver was back, Agent `001` reconnected.
- New archive records confirm that raw Sysmon telemetry is flowing end to end.

**Limitations**
- **Root cause not established.** The checks I ran (configuration tests, `ossec.log`, kernel OOM and kill logs) did not show why `wazuh-remoted` and `wazuh-logcollector` stopped. I have recorded this as an open item rather than state an unconfirmed cause.
- **Contributing factor (hypothesis, not confirmed):** the agent had been pointing at an incorrect manager address. In a lab where the VM gets its IP from DHCP, the server address can change between sessions. That would explain the agent losing contact, but it would not explain the manager components stopping.
- **Event ID 12 is not an indicator of compromise.** Windows writes registry events constantly during normal operation. Their presence only shows that the pipeline works. Judging whether activity is malicious requires the event details (process image, target object) and correlation with other events.
- Validation used **archives** (raw events), not **alerts**. Whether Sysmon events trigger Wazuh rules will be checked in a later phase.

---

## 8. Prevention and Next Steps

| Action | Purpose |
|---|---|
| Assign a static IP (or DHCP reservation) to the Wazuh server | Stop the agent's manager address from going stale |
| Monitor the manager's own health (for example, a cron check on `wazuh-control status` and port 1514) | Detect silent component failure early |
| If the problem recurs, capture `ossec.log`, `journalctl -u wazuh-manager` and `free -m` **before** restarting | Keep the evidence needed to identify the root cause |
| Confirm Sysmon events produce **alerts** in the dashboard, not just archive entries | Validate the detection layer |
| Begin Atomic Red Team simulations mapped to MITRE ATT&CK | Move from telemetry to detection engineering |

---

## 9. Skills Demonstrated

- Linux service and daemon troubleshooting
- Wazuh agent and manager connectivity diagnosis
- TCP listener verification (`ss`)
- Configuration validation and log review
- Raw Sysmon telemetry validation
- Evidence-based documentation that keeps confirmed findings separate from open items
