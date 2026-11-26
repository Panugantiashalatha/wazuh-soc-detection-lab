# Day 6: Wazuh Rules, Decoders and Detection Validation

**Date:** 30 October 2026 · Full write-up as a PDF: [`Day-06-Wazuh-Rules-Decoders-Report.pdf`](../reports/Day-06-Wazuh-Rules-Decoders-Report.pdf)

![Wazuh](https://img.shields.io/badge/Wazuh-4.14.8-blue) ![Status](https://img.shields.io/badge/Day%206-Complete-success) ![MITRE](https://img.shields.io/badge/MITRE-T1110%20%7C%20T1082-red)

> **TL;DR** – I traced how Wazuh turns a raw log into an alert (pre-decoding → decoding → rule matching), validated a rule with a positive and a negative test case, and investigated a live PowerShell alert (rule 91816) from my Windows endpoint. While doing so I found that the rule's MITRE mapping (T1082) under-describes the behaviour it caught, which looks more like **T1201 Password Policy Discovery**.

---

## 1. Lab Context

| Component | Value |
|---|---|
| SIEM | Wazuh 4.14.8 (manager on Ubuntu, `192.168.235.129`) |
| Endpoint | Windows `soc-Target` – agent `001` (`windows-Soc-Target`, `192.168.235.130`) |
| Telemetry | Windows Security, Sysmon, PowerShell/Operational (Script Block Logging, Event ID 4104) |
| Network | VMware NAT |
| Tools used | `wazuh-logtest`, `wazuh-analysisd -t`, `grep`, `sed`, `jq` |

## 2. Objectives

1. Understand the three stages of the Wazuh analysis pipeline.
2. Read and explain built-in and local rule definitions, including parent/child (`if_sid`) chaining.
3. Validate rule logic with a **positive** and a **negative** test case.
4. Correlate a real alert on the endpoint back to the rule that produced it.

---

## 3. How Wazuh Processes an Event

```
Raw log ──► Phase 1: Pre-decoding ──► Phase 2: Decoding ──► Phase 3: Rule matching ──► Alert
            (timestamp, hostname,      (decoder extracts       (rules evaluated as a
             program_name)              srcip, dstuser…)        parent → child tree)
```

Rules are evaluated as a tree. A child rule only fires if its parent (`<if_sid>`) has already matched, and the **most specific matching child wins**. This is the key concept behind both tests below.

---

## 4. Rule Analysis

### 4.1 Local rule 100001 (SSH, `local_rules.xml`)

This is the example rule Wazuh ships in `local_rules.xml`. I did not write it; I used it as a known-good reference to test the pipeline.

```xml
<rule id="100001" level="5">
  <if_sid>5716</if_sid>
  <srcip>1.1.1.1</srcip>
  <description>sshd: authentication failed from IP 1.1.1.1.</description>
  <group>authentication_failed,pci_dss_10.2.4,pci_dss_10.2.5,</group>
</rule>
```

| Element | Meaning |
|---|---|
| `if_sid 5716` | Only evaluated after built-in rule 5716 (generic sshd authentication failure) matches |
| `srcip 1.1.1.1` | Adds a condition on the decoded source IP field |
| Result | A more specific child of 5716 – fires for one IP only |

### 4.2 Built-in PowerShell rule chain (`0915-win-powershell_rules.xml`)

![PowerShell rule chain](screenshots/01-powershell-rule-chain.png)

```
91801  PowerShell/Operational channel group
 └─ 91802  Script Block event (ScriptBlockId present, level 0 – grouping only)
     ├─ 91803  CopyFromScreen          → level 14 (screen capture)
     ├─ 91816  $env:TEMP / USERNAME…   → level 4, T1082 (env-variable query)
     └─ 91817  child of 91816/91802
```

Level-0 rules (91802) never alert on their own; they exist only to group events so child rules can match against them. This keeps the ruleset efficient.

---

## 5. Rule Validation with `wazuh-logtest`

### 5.1 Positive test – event should match 100001

```text
Dec 10 01:02:02 host sshd[1234]: Failed none for root from 1.1.1.1 port 1066 ssh2
```

![Positive test](screenshots/02-logtest-positive-100001.png)

| Phase | Result |
|---|---|
| 1 – Pre-decoding | `program_name: sshd`, `hostname: host` |
| 2 – Decoding | decoder `sshd`, `srcip: 1.1.1.1`, `dstuser: root` |
| 3 – Rules | **Rule 100001, level 5** ✅ |

### 5.2 Negative test – change only the source IP

```text
Dec 10 01:02:02 host sshd[1234]: Failed none for root from 2.2.2.2 port 1066 ssh2
```

![Negative test](screenshots/03-logtest-negative-5716.png)

| Phase | Result |
|---|---|
| 2 – Decoding | `srcip: 2.2.2.2` |
| 3 – Rules | **Rule 5716, level 5** – MITRE T1110 (Brute Force) ✅ |

**Interpretation:** the event still alerts, but on the parent rule. The child's `srcip` condition failed, so evaluation stopped at 5716. This proves the custom condition is doing real filtering, not just relabelling every SSH failure.

> Both events are synthetic test strings, not real SSH attacks.

---

## 6. Live Alert Investigation – Rule 91816

Rather than only testing synthetic logs, I searched the manager's alert log for real detections from the Windows endpoint.

```bash
sudo grep '"id":"91816"' /var/ossec/logs/alerts/alerts.json | tail -n 3
```

![Live 91816 alerts](screenshots/04-live-alerts-91816.png)

| Field | Value |
|---|---|
| Rule | 91816 – *PowerShell script querying system environment variables* (level 4) |
| Agent | 001 `windows-Soc-Target` |
| Source | Event ID 4104, `Microsoft-Windows-PowerShell/Operational` |
| Fired | 3 times in ~3 seconds (`firedtimes` 5 → 7) |
| MITRE (as mapped) | T1082 – System Information Discovery |

**Script block content (summarised):**

```powershell
secedit /export /cfg $env:TEMP\secpol.cfg
Get-Content $env:TEMP\secpol.cfg | Select-String LockoutDuration   # then LockoutBadCount, ResetLockoutCount
Remove-Item $env:TEMP\secpol.cfg
```

### Analyst assessment

- **Why it fired:** the regex in 91816 matches `$env:TEMP`. The rule triggered on *how* the script referenced a path, not on *what* the script did.
- **What it actually did:** exported local security policy and read the **account lockout settings**, then deleted the export file. That is closer to **T1201 – Password Policy Discovery**, which an attacker would run before password spraying to stay under the lockout threshold.
- **Context:** this was activity I generated on my own lab endpoint, so it is benign here. In production, the same pattern from an unexpected user or host would deserve triage (who ran it, parent process, any authentication failures that followed).
- **Detection gap:** a version of this script that avoided `$env:` variables would not trigger 91816. A dedicated rule for `secedit /export` combined with lockout keywords would be more reliable. A dedicated rule for this is the planned follow-up (see [detections](../detections/README.md)).

### Side observation – self-generated noise

Running `sudo grep … alerts.json` on the manager itself produced rule **5402** (*Successful sudo to ROOT executed*). Analyst activity on the SIEM host shows up in the SIEM; in a real SOC this is expected and normally tuned or attributed rather than investigated.

---

## 7. Configuration Check

```bash
sudo /var/ossec/bin/wazuh-analysisd -t
```

Returned to the prompt with no errors, so the ruleset and configuration loaded cleanly.

---

## 8. Troubleshooting Log

| Problem | Root cause | Resolution |
|---|---|---|
| Replayed Windows 4104 event in `wazuh-logtest` reached Phase 2 but never matched Windows rules | The event was decoded by the generic `json` decoder, not the Windows EventChannel decoding path that agent events take, so rules depending on that path were never evaluated | Used the SSH example for validation; investigated the Windows rule via real alerts instead (Section 6). Day 7 then validated the real agent path end to end (the `windows_eventchannel` decoder) |
| `jq` returned *Unfinished string at EOF* on `archives.json` | The archive file was being written to while read, leaving a truncated final line | Extracted a single complete event and verified it with `jq empty … && echo VALID JSON` |
| `wazuh-logtest` reported *No decoder matched* | The command `sudo wazuh-logtest < file` was typed **inside** an already-running interactive logtest session, so the command text itself was treated as a log line | Exited the session and ran the redirect from the shell |
| Negative test still produced an alert | Expected behaviour: parent rule 5716 matches all sshd failures | Documented as proof of correct parent/child evaluation (Section 5.2) |

---

## 9. Results

| Activity | Result |
|---|---|
| Explain the three-phase pipeline | ✅ |
| Read built-in and local rules, including `if_sid` chains | ✅ |
| Positive rule test (100001) | ✅ Matched |
| Negative rule test (falls back to 5716) | ✅ Matched parent as expected |
| Correlate live alert to its rule (91816) | ✅ |
| Replay Windows event through Windows rules | ⚠️ Not achieved – decoder path differs, carried to Day 7 |
| `wazuh-analysisd -t` | ✅ No errors |

## 10. Limitations

- No new rule was written today; 100001 is Wazuh's shipped example.
- SSH test events were synthetic.
- The PowerShell activity was generated by me on a lab host, so it shows detection coverage, not a real intrusion.

## 11. Skills Demonstrated

`Wazuh ruleset analysis` · `wazuh-logtest` · `Rule logic validation (positive/negative testing)` · `Alert triage` · `MITRE ATT&CK mapping review` · `PowerShell Script Block Logging` · `jq / Linux CLI troubleshooting`

## 12. Next

Day 7 builds and tests a first custom rule with a harmless marker. A rule for **local security-policy export and lockout-setting enumeration** (`secedit /export` + `LockoutDuration|LockoutBadCount`, mapped to **T1201**) remains the follow-up.
