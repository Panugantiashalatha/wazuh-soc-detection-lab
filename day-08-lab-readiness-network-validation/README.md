# Day 8: Lab Readiness and Network Validation

**Date:** 4 November 2026 (per agent log timestamps)

![Wazuh](https://img.shields.io/badge/Wazuh-4.14.8-blue) ![Status](https://img.shields.io/badge/Day%208-Complete-success) ![Kali](https://img.shields.io/badge/Kali-Added-557C94)

> **TL;DR** – I added a Kali Linux attacker VM and validated every path the next attack simulations depend on: attacker → target, attacker → SIEM, and endpoint → SIEM. I fixed a one-way ping failure caused by Windows Firewall. I also found two issues that would have undermined later results: the **Wazuh agent was dropping events** (buffer flooded), and the lab is **not isolated from the internet**. Both are documented below with fixes, and must be addressed before Day 9.

---

## 1. Lab Topology

| Machine | OS | IP | Role |
|---|---|---|---|
| `ubutun` | Ubuntu | `192.168.235.129` | Wazuh 4.14.8 manager |
| `soc-Target` | Windows 11 | `192.168.235.130` | Monitored endpoint (agent 001, Sysmon, PowerShell logging) |
| Kali | Kali Linux | `192.168.235.131` | Attacker / testing |

```
                 VMware NAT  192.168.235.0/24   (gateway .2 → Internet)
   ┌────────────────┐        ┌────────────────┐        ┌────────────────┐
   │ Kali  .131     │ ─────► │ Windows .130   │ ─────► │ Wazuh   .129   │
   │ attacker       │  ICMP  │ agent 001      │ 1514   │ manager        │
   └────────────────┘  (+Day9│ Sysmon/PS logs │  TCP   │ alerts/archives│
                       tests)└────────────────┘        └────────────────┘
```

## 2. Objectives

1. Confirm two-way connectivity between all three VMs.
2. Confirm the endpoint can still deliver logs to Wazuh.
3. Identify anything that would make Day 9 attack-simulation results unreliable.

---

## 3. Endpoint Network Baseline

![Windows ipconfig and ping to Kali](screenshots/02-windows-ipconfig-ping-kali.png)

| Setting | Value |
|---|---|
| IPv4 | `192.168.235.130/24` |
| Gateway | `192.168.235.2` (VMware NAT) |
| Windows → Kali ping | 4/4 replies, 0% loss ✅ |

Kali: `ip -4 addr show eth0` → `192.168.235.131/24`; `ip route` → default via `192.168.235.2`, direct route to `192.168.235.0/24` ✅

---

## 4. Troubleshooting: One-Way Ping Failure

**Symptom:** Windows → Kali worked, but **Kali → Windows had 100% packet loss.**

![Kali ping to Windows: 100% packet loss](screenshots/04-kali-ping-windows-fail.png)

| Step | Check | Finding | Conclusion |
|---|---|---|---|
| 1 | `ip neigh show 192.168.235.130` (Kali) | MAC `00:0c:29:f2:b7:c1`, state `STALE` | Layer 2 works; Kali has resolved the target. The problem is above the network layer |
| 2 | `Get-NetConnectionProfile` (Windows) | Network category **Public** | Windows applies its most restrictive inbound defaults |
| 3 | `Get-NetFirewallProfile` | Firewall enabled on Domain, Private, Public | Firewall is active |
| 4 | `Get-NetFirewallRule -DisplayName "File and Printer Sharing (Echo Request - ICMPv4-In)"` | Rule **disabled** on all profiles | **Root cause:** inbound ICMP echo blocked |

![Network profile: Public](screenshots/03-windows-network-profile-public.png)

![Windows Firewall rule for inbound ICMP echo, disabled](screenshots/05-windows-firewall-icmp-rule.png)

**Fix:**

```powershell
Enable-NetFirewallRule -DisplayName "File and Printer Sharing (Echo Request - ICMPv4-In)"
```

**Retest:** `ping -c 4 192.168.235.130` from Kali → 4/4, 0% loss ✅

![Kali ping to Windows succeeding after the fix](screenshots/06-kali-ping-windows-success.png)

**Why one-way:** outbound ping from Windows is allowed, and the reply is permitted as return traffic. Unsolicited *inbound* echo requests from Kali hit the default-deny inbound policy.

> **Least-privilege note:** I enabled one specific rule, not "turn off the firewall". A tighter version scopes it to the attacker only:
> ```powershell
> Set-NetFirewallRule -DisplayName "File and Printer Sharing (Echo Request - ICMPv4-In)" -RemoteAddress 192.168.235.131
> ```

---

## 5. SIEM Reachability

| Test | From | Command | Result |
|---|---|---|---|
| ICMP | Kali | `ping -c 4 192.168.235.129` | ✅ 0% loss |
| TCP 1514 (agent events) | Kali | `nc -zv -w 3 192.168.235.129 1514` | ✅ Open |
| TCP 1515 (agent enrolment) | Kali | `nc -zv -w 3 192.168.235.129 1515` | ✅ Open |
| TCP 1516 (cluster) | Kali | `nc -zv -w 3 192.168.235.129 1516` | Refused – **expected** |
| TCP 1514 | Windows | `Test-NetConnection 192.168.235.129 -Port 1514` | ✅ `TcpTestSucceeded : True` |

**Port 1516** is used only for Wazuh multi-node cluster communication. This is a single-node deployment, so "connection refused" is the correct state, not a fault.

![Kali netcat checks against Wazuh ports 1514, 1515, 1516](screenshots/07-kali-nc-wazuh-ports.png)

![Windows Test-NetConnection to the manager on 1514](screenshots/08-windows-test-netconnection-1514.png)

**Security observation – port 1515:** Kali can reach the enrolment service. Unless enrolment is password-protected, any host on this network could register a rogue agent and inject fake events into the SIEM. Wazuh supports an enrolment password (`authd.pass`). This is noted for hardening.

---

## 6. Finding: Agent Event Loss

While checking the agent's log on the endpoint, I found:

```powershell
Get-Content "C:\Program Files (x86)\ossec-agent\ossec.log" -Tail 20
```

![Agent buffer warnings](screenshots/01-windows-agent-buffer-warning.png)

```text
2026/11/04 06:57:37 wazuh-agent: WARNING: Agent buffer is full: Events may be lost.
2026/11/04 06:57:52 wazuh-agent: WARNING: Agent buffer is flooded: Producing too many events.
```

| | |
|---|---|
| **What it means** | The agent produced events faster than its buffer could forward them, so some **events were dropped before reaching Wazuh** |
| **Likely cause** | High-volume sources (Sysmon, PowerShell Script Block Logging) bursting during activity |
| **Impact on this project** | In Day 9, a missing alert could mean "no detection" **or** "event never arrived". Without fixing this, a negative result can't be trusted |
| **Fix (planned)** | Raise `<client_buffer>` `queue_size` / `events_per_second` in the agent's `ossec.conf`, and/or filter noisy Sysmon event IDs. Re-check `ossec.log` after a burst of activity |

**Secondary finding:** repeated `sca: Integration checksum failed for policy 'cis_win11_enterprise.yml'`. SCA (CIS benchmark) results are being resent. This is low impact for detection testing and is logged for later.

---

## 7. Finding: Lab Is Not Isolated

`Get-NetConnectionProfile` shows **`IPv4Connectivity : Internet`**. VMware NAT gives every VM outbound internet access through `192.168.235.2`.

| Risk | Why it matters for Day 9 |
|---|---|
| Tools or payloads could reach real internet hosts | Attack simulations must stay inside the lab |
| Background Windows traffic (updates, telemetry) adds noise | Harder to isolate attack-generated events |

**Mitigation options:** move all three VMs to a **Host-only** or **LAN Segment** network for simulations, or block outbound traffic from the target except to `192.168.235.129`. If the NAT stays, every Day 9 test will be scoped by explicit target IP.

---

## 8. Telemetry Status

| Source | Event IDs previously observed | Re-verified today |
|---|---|---|
| Sysmon | 11 FileCreate, 12/13 Registry | ✅ Event ID 11 found in `archives.json` |
| PowerShell | 4104, 40962 | From Day 5–7 |
| Windows Security | 4624, 4672, 4688 | From Day 2 |

> Given the buffer finding (Section 6), "previously observed" is not proof of complete delivery. Day 9 tests will confirm each event in `archives.json` before judging alerts.

---

## 9. Results

| Check | Result |
|---|---|
| Windows ↔ Kali ICMP | ✅ (after firewall fix) |
| Kali → Wazuh ICMP / 1514 / 1515 | ✅ |
| Kali → Wazuh 1516 | Refused (expected, single node) |
| Windows → Wazuh 1514 | ✅ |
| Agent event delivery | ⚠️ Buffer overflow – events may be lost |
| Network isolation | ⚠️ Internet reachable via NAT |
| Enrolment hardening | ⚠️ 1515 open with no confirmed password |

## 10. Scope and Safety

- All activity was confined to my own VMs; no external systems were tested.
- Windows Firewall stayed enabled; one inbound ICMP rule was enabled.
- No malware, credential theft or destructive actions.

## 11. Skills Demonstrated

`Layered network troubleshooting (L2 → firewall)` · `Windows Firewall (PowerShell)` · `Wazuh architecture (1514/1515/1516)` · `Agent health monitoring` · `Lab isolation risk assessment`

## 12. Open items carried forward

| Item | Status by Day 11 |
|---|---|
| Tune agent `client_buffer` and confirm no buffer warnings under load | Not documented as done. Days 9 to 11 still list agent buffer warnings as a limitation |
| Decide on isolation | NAT kept; tests scoped by explicit target IP. Day 9 confirms the scan stayed inside the lab |
| Scope the ICMP rule to the attacker; set an enrolment password | Not documented as done |

**Day 9 method:** for each controlled action from Kali, record the command, the Windows or Sysmon event, its presence in `archives.json`, the Wazuh alert (or gap), and the analyst findings. See [Day 9](../day-09-recon-detection/README.md).

