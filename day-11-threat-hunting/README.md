# Day 11: Threat Hunting, Unusual Outbound HTTP from `svchost.exe`

**Date:** 14 November 2026

> **Wazuh SOC Home Lab · Day 11 of 14**
> Hypothesis-driven hunt across Sysmon process, network, file and registry telemetry, ending in an evidence-based disposition rather than a guess.

![Wazuh](https://img.shields.io/badge/SIEM-Wazuh-blue) ![Sysmon](https://img.shields.io/badge/Telemetry-Sysmon-informational) ![PowerShell](https://img.shields.io/badge/Tooling-PowerShell-5391FE) ![Status](https://img.shields.io/badge/Disposition-Unverified%20%2F%20No%20compromise-yellow)

---

## TL;DR

| | |
|---|---|
| **Trigger** | 25 Sysmon Event ID 3 records: `svchost.exe` (PID 2480) → `185.21.255.245:80` (`no-ptr.cilix.cloud`) |
| **Hypothesis tested** | Malware masquerading as `svchost.exe` and beaconing over plain HTTP |
| **What the evidence showed** | PID 2480 = `DoSvc` (Delivery Optimization) running as `NETWORK SERVICE`; DO registry activity; an active background caching job (≈208 MB over HTTP from a cache server) |
| **Disposition** | **Unverified contextual indicator, no confirmed malicious IOC, no evidence of compromise** |
| **Action** | Do **not** block the IP or disable Delivery Optimization on this evidence alone; preserve and revisit if it recurs |

---

## Lab environment

| Component | Detail |
|---|---|
| Endpoint | `windows-Soc-Target` (Windows 11), `192.168.235.130`, Wazuh agent `001` |
| SIEM | Wazuh manager on Ubuntu, `192.168.235.129` |
| Attacker VM | Kali Linux, `192.168.235.131` (used on [Day 10](../day-10-soc-investigation/README.md)) |
| Network | VMware NAT |
| Log source | `/var/ossec/logs/archives/archives.json` (`logall_json=yes`) |
| Sysmon channel | `Microsoft-Windows-Sysmon/Operational` |

## Hunt objective

Review endpoint telemetry for suspicious process and network activity, correlate it with Windows service and registry context, and **separate verified facts from hypotheses**.

## Hypotheses and ATT&CK mapping

These are the hypotheses *tested*. None were confirmed.

| Hypothesis | ATT&CK technique | Result |
|---|---|---|
| Malware disguised as a Windows system process | [T1036.005 Masquerading: Match Legitimate Name or Location](https://attack.mitre.org/techniques/T1036/005/) | Not supported. The PID mapped to a running Windows service; path and account were consistent |
| C2 beaconing over HTTP | [T1071.001 Application Layer Protocol: Web Protocols](https://attack.mitre.org/techniques/T1071/001/) | Not supported. The traffic pattern matched Delivery Optimization background caching |

---

## Methodology

```
Sysmon EID 3 (network)  ──►  PID 2480 / svchost.exe / NETWORK SERVICE
          │
          ▼
Service lookup by PID   ──►  DoSvc · "Delivery Optimization" · Running
          │
          ▼
Sysmon EID 11/12/13     ──►  DO swarm / job / cache registry paths
          │
          ▼
Get-DeliveryOptimizationStatus ──► Caching · Background · 208,393,552 bytes (HTTP, cache server)
          │
          ▼
Disposition: benign explanation likely, remote IP unverified
```

### Telemetry reviewed

| Sysmon Event ID | Meaning | Used for |
|---|---|---|
| 1 | Process creation | Explaining the `sudo.exe` events; looking for PID 2480's creation |
| 3 | Network connection | The outbound `185.21.255.245:80` records |
| 11 | File create | DO cache activity |
| 12 / 13 | Registry object / value | DO swarm, job and cache keys |

### Endpoint commands used

```powershell
# Process details for the PID seen in Sysmon EID 3
Get-CimInstance Win32_Process -Filter "ProcessId = 2480" |
    Select-Object ProcessId, ExecutablePath, CommandLine

# Map the PID to a Windows service
Get-CimInstance Win32_Service | Where-Object { $_.ProcessId -eq 2480 } |
    Select-Object Name, DisplayName, State, StartName, ProcessId

# Delivery Optimization job state
Get-DeliveryOptimizationStatus | Format-List *

# Delivery Optimization provider events in the Application log
Get-WinEvent -FilterHashtable @{
    LogName      = 'Application'
    ProviderName = 'Microsoft-Windows-DeliveryOptimization'
    StartTime    = [datetime]'2026-11-14T16:30:00'
    EndTime      = [datetime]'2026-11-14T17:10:00'
} -ErrorAction SilentlyContinue
```

---

## Key findings

### 1. Outbound network activity (observed)
- 25 Sysmon EID 3 records, `192.168.235.130` → `185.21.255.245:80/TCP`
- Destination hostname: `no-ptr.cilix.cloud`
- Window: ~`16:36:09` to `17:00:50 UTC`, 2026-11-14
- These are **25 event records**, not proven to be 25 distinct TCP sessions

### 2. PID 2480 maps to Delivery Optimization (high confidence)
- Service `DoSvc`, display name *Delivery Optimization*, state *Running*, account `NT AUTHORITY\NetworkService`

![PID 2480 maps to DoSvc](screenshots/02-pid2480-maps-to-dosvc.png)
*Service lookup: PID 2480 = `DoSvc` (Delivery Optimization), Running, NT Authority\NetworkService*

### 3. Delivery Optimization context (moderate confidence)

| Field | Value |
|---|---|
| Status | `Caching` |
| Priority | `Background` |
| File size / downloaded | `208,393,552` bytes |
| Bytes from HTTP | `208,393,552` |
| Bytes from cache server | `208,393,552` |
| Bytes from peers / Internet peers | `0` / `0` |
| Download duration | `00:04:31.908` |

All bytes came over HTTP from a cache server, which is consistent with port 80 traffic to a cache or CDN node. This does **not** prove that `185.21.255.245` was that server.

![Delivery Optimization status](screenshots/04-delivery-optimization-status.png)
*`Get-DeliveryOptimizationStatus`: background caching job, all bytes over HTTP from a cache server, none from peers*

### 4. `sudo.exe` process events (explained, analyst activity)
Two Sysmon EID 1 events show `sudo.exe /var/ossec/bin/agent_control -lc` launched by `soc-Target\Asha` at 16:44 and 16:47 UTC. That was me running a Linux command in Windows PowerShell by mistake; Windows replied that sudo was disabled. I kept these events in the report because they show the telemetry catching real operator activity and being correctly attributed.

![Wazuh agent running and sudo attempt](screenshots/01-wazuh-agent-and-sudo-attempt.png)
*Wazuh agent service running; `sudo` attempts in PowerShell return "Sudo is disabled on this machine"*

---

## IOC register

| Indicator | Type | Assessment |
|---|---|---|
| `185.21.255.245` | IPv4 | **Unverified.** No reputation verdict collected |
| `no-ptr.cilix.cloud` | Hostname | **Unverified.** A hostname alone does not establish ownership or intent |
| `C:\Windows\System32\svchost.exe` (PID 2480) | Process | Consistent with a Windows service; path alone is not proof of integrity |
| `DoSvc` | Service | Strong local context; not an IOC |
| `91739478BE75…F0E44614D` | SHA-256 (`sudo.exe`) | Explained by operator activity; not an IOC |

Full register and confidence levels: [`docs/ioc-analysis.md`](docs/ioc-analysis.md)

---

## Evidence gaps (stated honestly)

1. No Sysmon EID 1 creation record found for PID 2480 or its process GUID in the queried archive
2. The CIM query returned blank `ExecutablePath` and `CommandLine`
3. No Delivery Optimization provider events in the Application log for the window
4. No threat-intelligence lookup for the IP or hostname
5. No mapping between the remote IP and the specific cached file
6. Earlier Wazuh archive buffer warnings mean the event history may be incomplete

![CIM query with blank fields](screenshots/03-cim-blank-path-and-cmdline.png)
*Gap 2: CIM query for PID 2480 returns blank ExecutablePath and CommandLine*

![DO provider and Application log query](screenshots/05-do-provider-and-application-log.png)
*Gap 3: Delivery Optimization providers are registered to the Application log; the filtered query for 16:30–17:10 returned nothing*

## Next validation steps

- [ ] Reputation lookup for IP and hostname (record source and time)
- [ ] Correlate DNS, proxy and firewall logs for the same window
- [ ] Identify the DO job content with supported Windows diagnostics (e.g. `Get-DeliveryOptimizationLog`)
- [ ] Re-run the CIM query from an elevated session to test whether the blank fields are a permissions issue
- [ ] Verify the `svchost.exe` signature if there is a specific reason to doubt it
- [ ] Export the raw Wazuh archive records into `evidence/`

---

## Skills demonstrated

- Hypothesis-driven threat hunting mapped to MITRE ATT&CK
- Sysmon telemetry analysis across process, network, file and registry events
- Wazuh JSON archive querying
- Process-to-service attribution on Windows (PID → service → account)
- Evidence-based IOC triage with explicit confidence levels
- Avoiding false positives: not escalating an IP to "malicious" just because it looks unusual
- Clear documentation of limitations and evidence gaps

## Lessons learned

- An unusual hostname plus port 80 is a **lead**, not a verdict. The PID → service mapping changed the whole picture in one step.
- A missing creation event or blank command line is an **evidence gap**, not proof of tampering.
- Operator mistakes appear in telemetry too (`sudo.exe`). Being able to attribute them correctly is part of the job.

---

*Conclusions cover only the telemetry and time windows reviewed. They are not proof that no other malicious activity occurred.*
