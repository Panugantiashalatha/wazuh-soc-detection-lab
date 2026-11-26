# Day 3: Sysmon Telemetry into Wazuh

**Date of final verification:** 22 October 2026 · **Status:** Core verification complete; event-volume and agent-buffer limitations documented.

**Objective:** install Sysmon on the Windows 11 endpoint, collect the Sysmon Operational channel with the Wazuh agent, and verify the events end to end: Windows log, then manager archive, then dashboard.

> Addresses on this day (manager `192.168.235.130`, endpoint `192.168.235.128`) were later reassigned by DHCP. See [IP history](../docs/lab-architecture.md#ip-address-history).

## Result

| Check | Result |
|---|---|
| Sysmon 15.22 (schema 4.91) installed and running | Verified |
| Custom config applied (process, network, DNS, file, registry events on; **image load, Event ID 7, off**) | Verified |
| Agent collects `Microsoft-Windows-Sysmon/Operational` | Verified (`ossec.conf` block, agent log) |
| **Event ID 3** (network connection) | Verified end to end: local Sysmon log, `archives.json`, dashboard Discover |
| Event IDs 1 (process create) and 22 (DNS query) | Verified end to end earlier in the lab |
| Ten Sysmon event IDs observed in Wazuh Archives | 1, 2, 3, 5, 11, 12, 13, 15, 22, 26 (table below) |
| Sysmon-specific custom Wazuh rule | **Not created.** This day is collection, not detection |
| Loss-free delivery | **Not established.** Buffer warnings were seen |

## What I did

1. **Installed Sysmon** from Microsoft Sysinternals (`Sysmon64.exe -accepteula -i`) and confirmed the service and the Operational log.
2. **Wrote a Sysmon config.** The default install left network logging off, so I enabled the categories I needed and left image loading disabled.
3. **Told the agent to collect the channel** by adding a `<localfile>` block to `ossec.conf` (backup kept as `ossec.conf.bak`), validating the XML and restarting `WazuhSvc`.
4. **Enabled raw archiving** on the manager (`<logall_json>yes</logall_json>`) so non-alert events are searchable.
5. **Generated benign test activity** (`Start-Process notepad.exe`, `Resolve-DnsName example.org`, `Test-NetConnection example.com -Port 443`) and traced it through each layer.

```xml
<!-- Agent: collect Sysmon -->
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

## Problems found and how I handled them

| Problem | Cause | Action | Outcome |
|---|---|---|---|
| Network events not logged | Sysmon installed with default settings | Applied a config enabling the needed categories | Event ID 3 appeared locally |
| Sysmon events not visible in Wazuh | Agent was not collecting the channel | Added the `eventchannel` `localfile` block, restarted the agent | Events reached the manager archive |
| Agent buffer at 90%, "full", "flooded" | High-volume registry events (Event IDs 12 and 13), mostly from `MoUsoCoreWorker.exe`. A 2-minute sample showed 3,903 Event ID 12 and 1,099 Event ID 13 records | One **narrow** exclusion on `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Wosc\Client\Persistent` | That path stopped appearing, but other registry noise and occasional warnings remained |
| Event ID 3 showed "No Results" in Discover | Searched `wazuh-alerts-*` instead of `wazuh-archives-*` | Switched data view | Event found. A raw Sysmon event is not automatically an alert |
| Filebeat "connection refused" to `127.0.0.1:9200` in logs | Historical, around 06:08 to 06:10 UTC | `filebeat test output`, service checks | Output test passed; both services active |

```xml
<!-- Sysmon: narrow exclusion for one noisy registry path -->
<RegistryEvent onmatch="exclude">
  <TargetObject condition="begin with">HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Wosc\Client\Persistent</TargetObject>
</RegistryEvent>
```

**Trade-off:** exclusions cut noise and agent load but also remove matching telemetry. The exclusion is deliberately narrow and documented.

## Sysmon event IDs observed in Wazuh Archives

| ID | Type | Example observed | Assessment |
|---:|---|---|---|
| 1 | Process create | Verified earlier; record not retained | Collection confirmed |
| 2 | File creation time changed | `msedge.exe`, Edge `Network Persistent State`, 2026-10-22 07:03:29 UTC | Routine browser activity |
| 3 | Network connect | `svchost.exe` to `2.21.64.142:80` (Akamai), record 3982790 | Collection confirmed; ordinary traffic |
| 5 | Process terminated | Reported found; record details not reviewed | Counted on that basis only |
| 11 | File create | `RuntimeBroker` prefetch file created by `svchost.exe` | Routine Windows activity |
| 12 | Registry object | `CreateKey` under `...\Diagnostics\DiagTrack` by `svchost.exe` | Windows diagnostics |
| 13 | Registry value set | `...\DiagTrack\LastSuccessfulUploadTime` | Timestamp update |
| 15 | File stream created | `Zone.Identifier` on `TileCollectionCache.dat` (ZoneId=3) | Internet-zone metadata, not proof of malice |
| 22 | DNS query | `example.org` from `powershell.exe` | Collection confirmed |
| 26 | File delete detected | `svchost.exe` deleted a `RuntimeBroker` prefetch file | Background OS activity |

Most records are routine Windows background activity. None is evidence of an attack.

## Evidence

![Sysmon service running](screenshots/day3-sysmon-service.png)
*Sysmon service running.*

![Active Sysmon configuration with NetworkConnect enabled](screenshots/day3-sysmon-config.png)
*Active Sysmon configuration showing NetworkConnect enabled.*

![Wazuh agent collecting the Sysmon channel](screenshots/day3-wazuh-agent-sysmon-channel.png)
*Agent log or `ossec.conf` showing the Sysmon Operational channel being collected.*

![Event ID 1 in Discover](screenshots/day3-sysmon-event1-discover.png)
*Event ID 1 (process creation) in `wazuh-archives-*`.*

![Event ID 22 in Discover](screenshots/day3-sysmon-event22-discover.png)
*Event ID 22 (DNS query) in `wazuh-archives-*`.*

![Event ID 3 in Discover](screenshots/day3-sysmon-event3-discover.png)
*Event ID 3 (network connection) expanded in `wazuh-archives-*`, with provider, channel, agent, process and destination visible.*

![Agent buffer warnings](screenshots/day3-agent-buffer-warning.png)
*Agent buffer warnings from `ossec.log`.*

## Limitations

- **Event loss is not ruled out.** Buffer-full and flooded warnings were seen. A later targeted search of the current log found none, which does not prove the problem is gone or rule out rotated logs.
- Two `Could not read XML string` warnings were counted in the manager log. One sample involved a very large Event ID 13 `Details` field. The cause and any effect on event loss are not established.
- Registry noise is reduced, not resolved.
- Only specific records were verified end to end, not every generated event.
- An ordinary network connection or an ATT&CK tag is not proof of malicious behaviour.

## Detailed write-up

[`docs/full-report.md`](docs/full-report.md) has the full command log, Filebeat and indexer troubleshooting, and the dashboard query templates.

## Skills demonstrated

Sysmon deployment and configuration · EventChannel collection · telemetry noise tuning · archive versus alert data views · Filebeat and indexer troubleshooting · evidence-based reporting
