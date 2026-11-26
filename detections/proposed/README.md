# Proposed rules

[`portscan-rule.xml`](portscan-rule.xml) is a **proposal, not a deployed or tested rule**.

It builds on built-in rule 60104 (generic Windows audit failure) and fires when one source address hits several different destination ports in a short window, while ignoring multicast noise like the SSDP traffic seen in this lab.

## To test it

1. Copy the rule into `/var/ossec/etc/rules/local_rules.xml` on the manager.
2. Check field names against a decoded event (JSON view in the dashboard).
3. `sudo /var/ossec/bin/wazuh-logtest`, paste a decoded 5152 event, confirm the rule matches.
4. Restart the manager, rerun the Nmap scan, and capture the alert.
5. Tune `frequency` and `timeframe` against normal traffic.

## Why it is not tested

The Wazuh manager was not rule-edited on Day 9. I would rather publish an honest proposal than claim detection I have not shown.
