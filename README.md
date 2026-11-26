# Wazuh SOC Detection Lab

A home SOC lab built from scratch: a **Wazuh SIEM** monitoring a **Windows 11 endpoint** (Windows Security, Sysmon and PowerShell telemetry), attacked from **Kali Linux**, with detections, an incident investigation and a threat hunt documented from raw evidence.

![Wazuh](https://img.shields.io/badge/Wazuh-4.14.8-blue) ![Sysmon](https://img.shields.io/badge/Sysmon-15.22-informational) ![Platform](https://img.shields.io/badge/Endpoint-Windows%2011-0078D4) ![Attacker](https://img.shields.io/badge/Attacker-Kali%20Linux-557C94) ![Progress](https://img.shields.io/badge/Progress-Days%201--11%20of%2014-success)

![Lab architecture: Kali, Windows 11 endpoint with Sysmon and Wazuh agent, and the Wazuh manager on one VMware NAT network](docs/images/architecture.png)

## What this project shows

- **Built and ran a SIEM.** Deployed Wazuh 4.14.8 (manager, indexer, dashboard) and onboarded a Windows endpoint with three telemetry sources: Security log, Sysmon and PowerShell Script Block logging.
- **Traced an attack end to end.** A controlled Nmap scan from Kali was followed through Windows Firewall, Security Event 5152, the Wazuh agent, the manager archive and the alert. Along the way I found the agent's own filter silently excluding the event I needed, and fixed it.
- **Tested a detection properly.** Wrote a custom rule, proved it with a positive and a negative test, and recorded the false positive it produced.
- **Investigated and hunted without overclaiming.** The investigation and the threat hunt each end with an evidence-based disposition, stated confidence and a list of what the evidence does *not* show.

## Results at a glance

| Day | Focus | Outcome |
|---|---|---|
| [1](day-01-architecture-and-deployment/) | Architecture and deployment | Wazuh all-in-one on an Ubuntu VM; component roles and endpoint-to-dashboard data flow documented |
| [2](day-02-windows-security-telemetry/) | Windows Security telemetry | Events 4624, 4625, 4688, 4672 validated. Found Process Creation auditing disabled, enabled it, confirmed 4688 reaches Wazuh |
| [3](day-03-sysmon-telemetry/) | Sysmon telemetry | Sysmon installed and tuned; Event ID 3 verified at three points (local log, archive, dashboard); 10 Sysmon event IDs observed in the archive |
| [4](day-04-troubleshooting-telemetry-validation/) | Troubleshooting | Disconnected agent and stopped manager receiver restored; pipeline re-validated layer by layer. Root cause not established, and the write-up says so |
| [5](day-05-powershell-logging/) | PowerShell logging | Enabled Script Block Logging, added the channel to the agent, confirmed Event 4104 in the archive and a rule 91816 alert |
| [6](day-06-rules-and-decoders/) | Rules and decoders | Traced the decode-and-match pipeline, ran positive and negative `wazuh-logtest` cases, and challenged a built-in rule's ATT&CK mapping (T1082 vs T1201) |
| [7](day-07-custom-detection-rule/) | Custom detection rule | Custom rule 100100 with positive, negative and false-positive testing |
| [8](day-08-lab-readiness-network-validation/) | Lab readiness | Fixed a one-way ping failure (Windows Firewall); found agent event loss, an unisolated lab and an open enrolment port |
| [9](day-09-recon-detection/) | Recon detection | Nmap scan traced to Event 5152 and rule 60104; found and removed the agent exclusion hiding the event |
| [10](day-10-soc-investigation/) | SOC investigation | Timeline and findings: blocked reconnaissance, no compromise demonstrated |
| [11](day-11-threat-hunting/) | Threat hunting | Unusual `svchost.exe` HTTP traffic traced to Delivery Optimization; IOC left unverified, not blocked |

## Start here

If you only read three things:

1. **[Day 9: Recon detection](day-09-recon-detection/README.md)**: the pipeline looked healthy while an agent filter was hiding the evidence. Shows how I verify each hop instead of trusting the service status.
2. **[Day 11: Threat hunting](day-11-threat-hunting/README.md)**: a hypothesis-driven hunt that ends in "unverified, do not block" because that is what the evidence supports.
3. **[Day 7: Custom detection rule](day-07-custom-detection-rule/README.md)**: my own rule firing on my own search commands, and what that teaches about substring detections.

## Skills demonstrated

| Area | Where |
|---|---|
| SIEM deployment and endpoint onboarding | Days 1, 2, 4 |
| Windows Security auditing (`auditpol`, Events 4624/4625/4672/4688/5152) | Days 2, 9, 10 |
| Sysmon configuration, noise tuning and trade-offs | Days 3, 8 |
| PowerShell Script Block Logging (Event 4104) | Days 5, 6, 7 |
| Wazuh rules, decoders, `wazuh-logtest`, rule chaining (`if_sid`) | Days 6, 7 |
| Detection testing: positive, negative and false-positive cases | Days 6, 7 |
| Controlled attack simulation (Nmap from Kali, own lab only) | Days 8, 9 |
| Alert triage, incident timeline, evidence-based conclusions | Days 6, 9, 10 |
| Threat hunting and IOC triage with confidence levels | Day 11 |
| MITRE ATT&CK mapping and mapping review | [docs/mitre-attack-mapping.md](docs/mitre-attack-mapping.md) |
| Linux and PowerShell troubleshooting (`jq`, `ss`, `systemctl`, `Get-WinEvent`) | Days 4, 8, 9 |

## What this lab does not show

Stated up front because the evidence is limited in these ways:

- **Detection coverage is thin.** The only custom rule I have deployed is a test-marker rule (Day 7). The port-scan rule ([proposed](detections/proposed/portscan-rule.xml)) and a password-policy-discovery rule (T1201) are not written or tested yet.
- **Collection is not proven loss-free.** The Windows agent logged buffer-full warnings (Days 3, 8). I do not claim every event was delivered.
- **The lab is not air-gapped.** VMware NAT gives the VMs outbound internet access (Day 8).
- **All activity is self-generated and benign.** Results show detection coverage on my own lab hosts, not a real intrusion.
- **Some evidence is still to capture.** Each day lists its own gaps, for example the Kali-sourced Event 5152 screenshot on Day 9.

## Roadmap

| Day | Plan | Status |
|---|---|---|
| 12 | MITRE ATT&CK mapping of all findings | Draft in [docs/mitre-attack-mapping.md](docs/mitre-attack-mapping.md) |
| 13 | Full incident report | Planned |
| 14 | Publication, plus follow-ups: T1201 rule, validate the port-scan rule, tune agent buffer, DHCP reservation for the manager | Planned |

## Repository map

```
wazuh-soc-detection-lab/
├── README.md
├── day-01-architecture-and-deployment/
├── day-02-windows-security-telemetry/
├── day-03-sysmon-telemetry/
├── day-04-troubleshooting-telemetry-validation/
├── day-05-powershell-logging/
├── day-06-rules-and-decoders/
├── day-07-custom-detection-rule/
├── day-08-lab-readiness-network-validation/
├── day-09-recon-detection/
├── day-10-soc-investigation/
├── day-11-threat-hunting/
├── detections/        # rule register, deployed rule, proposed rule
├── docs/              # architecture, IP history, ATT&CK mapping
└── reports/           # PDF reports (Days 2 and 6)
```

Each day folder has a `README.md` (summary, evidence, limitations), a `screenshots/` folder, and, for longer days, a `docs/` folder with the detailed write-ups.

## How the write-ups are built

Every day separates what was **verified** from what was **not**. Wazuh rule descriptions and ATT&CK tags are treated as context, not proof, and checked against the raw event fields. Lab IP addresses changed over time (DHCP), so older days show older addresses; see [docs/lab-architecture.md](docs/lab-architecture.md).

## Scope and safety

All testing is performed in a private virtual lab on systems I own. Failed-logon tests and the Nmap scan were deliberate and limited to the lab. No third-party systems were scanned. Credentials generated by the Wazuh installer are never committed.

## Author

**Asha Latha Panuganti**, MSc Cyber Security, Aston University.

## License

[MIT](LICENSE)
