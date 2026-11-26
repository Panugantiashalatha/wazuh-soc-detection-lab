# Detections

Rule register for this lab. Custom rule IDs use the `100000+` range.

| ID | Level | Purpose | Status | File | Documented in |
|---|---|---|---|---|---|
| 100001 | 5 | sshd failure from `1.1.1.1` | Wazuh's shipped example, **not written by me**. Used as a known-good reference for `wazuh-logtest` | n/a | [Day 6](../day-06-rules-and-decoders/README.md) |
| 100100 | 7 | PowerShell test-marker detection | **Deployed and tested** (positive, negative, false positive) | [`local_rules.xml`](local_rules.xml) | [Day 7](../day-07-custom-detection-rule/README.md) |
| 100200 | 8 | Possible port scan: several blocked destination ports from one source | **Proposed, untested** | [`proposed/portscan-rule.xml`](proposed/portscan-rule.xml) | [Day 9](../day-09-recon-detection/docs/detection-notes.md) |

## Notes

- Rule 100100 detects a harmless test string. It proves the pipeline (agent, decoder, rule, alert) and the testing method. It is not a detection of real attacker behaviour.
- The proposed port-scan rule was first drafted as `100100`, which collides with the Day 7 rule. It is renumbered `100200` here.
- A rule for local security-policy export and lockout enumeration (`secedit /export` with lockout keywords, T1201) is the planned follow-up from Days 6 and 7. It is not written yet.

## Validate a rule before deploying

```bash
# Run on the Wazuh manager
python3 -c "import xml.etree.ElementTree as ET; ET.parse('/var/ossec/etc/rules/local_rules.xml'); print('XML syntax is valid')"
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
```
