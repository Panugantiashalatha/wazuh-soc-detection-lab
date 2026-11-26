# MITRE ATT&CK Mapping (Draft, Day 12)

Every technique below comes from a documented day in this lab. The **Status** column says whether it was observed, only proposed, or tested and not supported. Wazuh's ATT&CK tags are detection context: they are reviewed against the raw event, not accepted as findings.

| Technique | Where | What happened | Status |
|---|---|---|---|
| [T1082](https://attack.mitre.org/techniques/T1082/) System Information Discovery | Days 5, 6 | Built-in rule 91816 fired on lab-generated PowerShell (`secedit /export`, lockout queries) because it matches `$env:TEMP` | Observed (Wazuh mapping). I assessed the mapping as under-describing the behaviour |
| [T1201](https://attack.mitre.org/techniques/T1201/) Password Policy Discovery | Days 6, 7 | The same script exported local security policy and read lockout settings, which fits T1201 better than T1082 | Analyst assessment. No rule exists yet; planned |
| [T1110](https://attack.mitre.org/techniques/T1110/) Brute Force | Day 6 | Built-in rule 5716 tagged a **synthetic** SSH failure in `wazuh-logtest` | Test only, not a real attack |
| [T1046](https://attack.mitre.org/techniques/T1046/) Network Service Discovery | Days 9, 10 | Nmap TCP scan of ports 135, 139, 445, 3389, 5985. Blocked by Windows Firewall, logged as Event 5152 | Observed. Rule 60104 carries **no** ATT&CK tag; the proposed port-scan rule would tag T1046 but is untested |
| [T1036.005](https://attack.mitre.org/techniques/T1036/005/) Masquerading: Match Legitimate Name or Location | Day 11 | Hypothesis: malware posing as `svchost.exe` | Tested, not supported. PID mapped to the `DoSvc` service |
| [T1071.001](https://attack.mitre.org/techniques/T1071/001/) Application Layer Protocol: Web Protocols | Day 11 | Hypothesis: C2 beaconing over HTTP | Tested, not supported. Pattern matched Delivery Optimization caching |
| [T1484](https://attack.mitre.org/techniques/T1484/) Domain Policy Modification | Day 2 | Wazuh tagged Event 4672 (privileges assigned at logon) with T1484 | Tag judged loose. Standalone workstation, no policy change in the event |

## Coverage gaps

- No deployed detection maps to T1046 or T1201 yet.
- Sysmon image-load events (Event ID 7) are disabled, which limits visibility of some techniques.
- Agent buffer warnings mean some events may not have reached the manager (Days 3, 8).
