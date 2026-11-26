# Day 7: Detection Engineering and False-Positive Testing

![Wazuh](https://img.shields.io/badge/Wazuh-4.14.8-blue) ![Status](https://img.shields.io/badge/Day%207-Complete-success) ![Rule](https://img.shields.io/badge/Custom%20Rule-100100-orange)

> **TL;DR** – I wrote my first custom Wazuh rule (100100), validated it end-to-end on a live Windows agent, and proved it with a positive and a negative test. During testing, the rule fired on my own **search commands** because they contained the detection string. This showed me first-hand how naive substring matching creates false positives and is something to tune.

---

## 1. Lab Context

| Component | Value |
|---|---|
| SIEM | Wazuh 4.14.8 manager on Ubuntu (`ubutun`) |
| Endpoint | Windows `soc-Target` – agent `001` (`windows-Soc-Target`) |
| Telemetry | PowerShell/Operational – Script Block Logging (Event ID 4104) |
| Rule file | `/var/ossec/etc/rules/local_rules.xml` (copy in [`detections/`](../detections/local_rules.xml)) |

## 2. Objective

Build a custom detection on top of the built-in PowerShell rule chain, confirm it fires on the intended activity, confirm it does **not** fire on similar but different activity, and record any false positives.

> **Why a test marker?** A unique, harmless string isolates the detection pipeline (agent → decoder → rule → alert) from detection *quality*. Once the pipeline is proven, the same method is applied to real attacker behaviour (see Next Steps).

---

## 3. Detection Logic

Rule file: [`detections/local_rules.xml`](../detections/local_rules.xml).

```xml
<group name="local,windows,powershell,">
  <rule id="100100" level="7">
    <if_sid>91802</if_sid>
    <field name="win.eventdata.scriptBlockText" type="pcre2">WAZUH_DAY7_CUSTOM_RULE_TEST</field>
    <description>Day 7: Custom PowerShell test marker detected.</description>
  </rule>
</group>
```

| Element | Purpose |
|---|---|
| `if_sid 91802` | Only evaluated for PowerShell Script Block events (4104) |
| `field scriptBlockText` | Matches the marker in the executed script text |
| `level 7` | Higher than the built-in PowerShell rules (level 4), so it stands out in the dashboard |

```
91801  PowerShell/Operational channel
 └─ 91802  Script Block event (level 0, grouping only)
     └─ 100100  Day 7 test marker   → level 7   ← custom
```

---

## 4. Configuration Validation

| Check | Command | Result |
|---|---|---|
| XML syntax | `python3 -c "import xml.etree.ElementTree as ET; ET.parse('/var/ossec/etc/rules/local_rules.xml'); print('XML syntax is valid')"` | ✅ Valid |
| Ruleset load | `sudo /var/ossec/bin/wazuh-analysisd -t` | ✅ No errors |
| Apply | `sudo systemctl restart wazuh-manager` → `systemctl status` | ✅ Active (running) |

> Checking the XML before restarting avoids taking the manager down because of a typo in a rule file.

![Validation](screenshots/01-validation.png)

---

## 5. Test Results

### 5.1 Positive test – should alert

```powershell
Write-Output "WAZUH_DAY7_CUSTOM_RULE_TEST"
```

![Positive alert](screenshots/02-positive-alert-100100.png)

| Field | Value |
|---|---|
| Rule | **100100**, level 7 ✅ |
| Description | Day 7: Custom PowerShell test marker detected. |
| Agent | 001 `windows-Soc-Target` |
| Event ID | 4104 |
| Decoder | `windows_eventchannel` |
| Event record ID | 2061 |

The `windows_eventchannel` decoder confirms this was a **real agent event**, not a logtest replay. It took the path that the replayed JSON event in Day 6 couldn't reach.

### 5.2 Negative test – should not alert

```powershell
Write-Output "WAZUH_DAY7_NEGATIVE_TEST"
```

**Step 1 – Prove the event reached Wazuh** (otherwise "no alert" proves nothing):

```bash
sudo grep -a 'WAZUH_DAY7_NEGATIVE_TEST' /var/ossec/logs/archives/archives.json
```

✅ Present at **23:41:27 UTC**, Event ID 4104, record ID 2169.

**Step 2 – Prove rule 100100 did not fire on it:**

```bash
sudo grep -a '"id":"100100"' /var/ossec/logs/alerts/alerts.json | tail -n 1
```

✅ Latest 100100 alert at **23:38:17 UTC**, three minutes **before** the negative test.

![Negative test](screenshots/03-negative-archive-vs-alerts.png)

| Test | Event received | Rule 100100 fired | Expected | Outcome |
|---|---|---|---|---|
| Positive | ✅ (record 2061) | ✅ | Alert | ✅ Pass |
| Negative | ✅ (record 2169) | ❌ | No alert | ✅ Pass |

---

## 6. False Positive Found

While hunting for my positive alert, I ran PowerShell searches such as:

```powershell
Get-WinEvent -LogName "Microsoft-Windows-PowerShell/Operational" |
  Where-Object { $_.Message -like "*WAZUH_DAY7_CUSTOM_RULE_TEST*" }
```

**These searches triggered rule 100100.** Script Block Logging records the full text of every command. My search command contained the marker string, so the rule could not tell *running* the test from *looking for* it.

![False positive](screenshots/04-false-positive.png)

**Why this matters in a real SOC:** the same thing happens with production rules. A rule matching `mimikatz` in script text will also fire when an analyst or EDR script searches for the word "mimikatz". Every substring-based detection needs this kind of test before deployment.

---

## 7. Tuning Opportunities

| Issue | Proposed fix | Status |
|---|---|---|
| Rule fires on searches containing the marker | Add an exclusion field (`negate="yes"`) for search patterns such as `Get-WinEvent`, `Select-String`, `-like`, then re-test in `wazuh-logtest` | Planned |
| Rule was placed inside the example `local,syslog,sshd` group, so alerts inherited SSH groups | Move Windows detections into their own `<group name="local,windows,powershell,">` | Planned |
| Only one positive and one negative case | Build a small test set: marker in a variable, in a comment, in a search, in a file name | Planned |

## 8. Limitations

- Marker strings are benign; this validates the pipeline and rule logic, not detection of real malicious PowerShell.
- One negative case shows one non-match, not the absence of all false positives.
- Script Block Logging can be disabled or bypassed by an attacker with sufficient privileges. This rule relies on it being enabled.

## 9. Skills Demonstrated

`Custom Wazuh rule authoring` · `Rule chaining (if_sid)` · `Positive/negative test design` · `False-positive analysis` · `PowerShell Script Block Logging` · `Archive vs alert log correlation`

## 10. Next Steps

Apply the same method to a real technique: a rule for **local security-policy export and lockout enumeration** (`secedit /export` + `LockoutDuration|LockoutBadCount`), mapped to **MITRE T1201 – Password Policy Discovery**. This is the gap identified in [Day 6](../day-06-rules-and-decoders/README.md), where built-in rule 91816 caught this behaviour only incidentally via `$env:TEMP`.
