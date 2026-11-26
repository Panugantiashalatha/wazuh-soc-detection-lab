# Detection notes and next steps

## What Rule 60104 does and does not give you

Rule 60104 ("Windows audit failure event", level 5, groups `windows, windows_security`) fires on **any** Windows audit-failure event that Wazuh collects. It confirmed the pipeline works. It is not a reconnaissance detection:

- It cannot tell a port scan from a single dropped packet.
- It fires for harmless background drops as well as hostile ones.
- Its `firedtimes` counter is cumulative for the rule across all matching events. It does not count ports, scans or attackers.

## The noise problem (seen in this lab)

The dashboard query `agent.name:"windows-Soc-Target" AND data.win.system.eventID:5152` returned 48 hits in 24 hours, and the event I opened was SSDP multicast (`192.168.235.1` to `239.255.255.250:1900`, UDP, `svchost.exe`), not the scan. See [evidence 10](../screenshots/10-event-5152-network-fields-ssdp.png).

An analyst triaging this alert should narrow by what makes a scan distinct:

| Pivot | Query (DQL) | Why |
|---|---|---|
| By source | `data.win.eventdata.sourceAddress:192.168.235.131` | Isolate the suspected scanner |
| Exclude multicast | `NOT data.win.eventdata.destAddress:239.255.255.250` | Remove SSDP noise |
| By protocol | `data.win.eventdata.protocol:6` | TCP only, as for Nmap `-sT` |
| By ports | `data.win.eventdata.destPort:(135 OR 139 OR 445 OR 3389 OR 5985)` | The scanned set |

The signature of a scan is **one source, many different destination ports, short window**. A single 5152 is noise; five different ports from one host in a few seconds is a pattern.

## Proposed improvement: a frequency rule

[`detections/proposed/portscan-rule.xml`](../../detections/proposed/portscan-rule.xml) sketches a correlation rule that fires when one source hits several different destination ports within seconds. **It has not been deployed or tested.** It is numbered `100200` because `100100` is already used by the deployed Day 7 rule. Field names and behaviour must be confirmed against my own decoded events (the dashboard shows `data.win.eventdata.sourceAddress` and `destPort`) before relying on it.

## Other gaps to close

| Gap | Next step |
|---|---|
| No network-layer view of the scan | Add Suricata or Zeek on a network sensor, or Sysmon Event 3 where applicable |
| No MITRE mapping on this alert | Tag the proposed rule with T1046 (Network Service Discovery) |
| Archive reliability | Investigate the earlier buffer warnings and the malformed archive line |
| Evidence | Capture the Kali-sourced 5152 and archive record screenshots |

## Day 10 plan

Correlate the scan, the Windows events and the Wazuh alerts into a single incident timeline, and write an analyst-style triage note.
