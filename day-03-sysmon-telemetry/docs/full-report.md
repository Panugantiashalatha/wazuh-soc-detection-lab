# Day 3: Sysmon Telemetry with Wazuh (Full Report)

> Summary and evidence: [README](../README.md). This is the detailed write-up.

**Project:** 14-Day Wazuh SOC Lab  
**Day:** 3 — Sysmon installation, event collection, and dashboard verification  
**Date of final verification:** 22 October 2026  
**Environment:** VMware Workstation NAT network  
**Status:** Core verification completed; event-volume and agent-buffer limitations remain documented.

---

## 1. Executive summary

The objective for Day 3 was to install Microsoft Sysmon on the Windows 11 SOC target, configure useful telemetry, forward the Sysmon Operational event channel to Wazuh, and verify the events in Wazuh Dashboard.

**Core result:** Sysmon Event ID 3 (Network connection) was confirmed in all three places needed for end-to-end verification:

1. Windows Sysmon Operational event log.
2. Wazuh manager raw archive at `/var/ossec/logs/archives/archives.json`.
3. Wazuh Dashboard Discover using the `wazuh-archives-*` data view.

Sysmon Event ID 1 (Process creation) and Event ID 22 (DNS query) were also previously verified end-to-end during the lab.

A major troubleshooting lesson was that **Alerts and Archives are different data views**. The event was being searched in `wazuh-alerts-*` at one point, which returned no results. Switching to `wazuh-archives-*` and searching `data.win.system.eventID:3` showed the event. A normal Sysmon network event does not automatically become a Wazuh alert: it must match a rule that produces an alert.

**Outstanding limitation:** the Windows Wazuh agent repeatedly reported buffer pressure and event loss risk, mainly while Sysmon registry telemetry was noisy. A narrow registry exclusion was added for a high-volume Windows Update-related registry path. This reduced that specific noise, but did not eliminate all registry-event volume. The project should not claim that every Sysmon event was delivered or indexed.

---

## 2. Lab environment

| Component | Details |
|---|---|
| Wazuh all-in-one server | Ubuntu VM, hostname `ubutun` |
| Ubuntu/Wazuh IP | `192.168.235.130` |
| Windows endpoint | Windows 11 VM, hostname `soc-Target` |
| Windows endpoint IP | `192.168.235.128` |
| Wazuh agent name | `windows-Soc-Target` |
| Wazuh agent ID | `001` |
| Dashboard | `https://192.168.235.130` |
| Sysmon log channel | `Microsoft-Windows-Sysmon/Operational` |
| Raw archive file | `/var/ossec/logs/archives/archives.json` |
| Discover archive index example | `wazuh-archives-4.x-2026.10.22` |

The Ubuntu terminal was accessed from Windows PowerShell with SSH:

```powershell
ssh asha123@192.168.235.130
```

Run Ubuntu commands only in the Ubuntu SSH shell. Run Windows commands in PowerShell on the Windows 11 SOC target. Commands that change configuration should be run elevated where noted.

---

## 3. Learning resources used/recommended

- Microsoft Sysmon download and overview: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- Microsoft Sysmon event reference: https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events
- Wazuh documentation: https://documentation.wazuh.com/current/
- Wazuh rules and decoders: https://documentation.wazuh.com/current/user-manual/ruleset/
- Wazuh rule testing: https://documentation.wazuh.com/current/user-manual/ruleset/testing.html
- MITRE ATT&CK: https://attack.mitre.org/

---

## 4. Sysmon installation on Windows 11

### 4.1 Installation performed

Sysmon was downloaded from Microsoft's official Sysinternals page as `Sysmon.zip`, extracted under:

```text
C:\Users\Asha\Downloads\Sysmon
```

The `Sysmon64.exe` binary was copied to:

```text
C:\Sysmon\Sysmon64.exe
```

Sysmon was installed from an elevated PowerShell window:

```powershell
C:\Sysmon\Sysmon64.exe -accepteula -i
```

The installer reported that Sysmon64 and SysmonDrv were installed and started.

### 4.2 Service and log checks

Commands used in elevated PowerShell:

```powershell
Get-Service *Sysmon*
```

```powershell
Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational'
```

```powershell
Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' |
    Select-Object LogName, IsEnabled, RecordCount
```

The service was reported as running, and the Sysmon Operational channel was enabled and had records.

To inspect the active configuration:

```powershell
C:\Sysmon\Sysmon64.exe -c
```

The installed Sysmon version was **15.22**, with schema version **4.91**.

---

## 5. Sysmon configuration

### 5.1 Configuration file

The configuration file was created at:

```text
C:\Sysmon\sysmon-config.xml
```

The initial configuration enabled collection for these event categories by defining empty `onmatch="exclude"` filters:

- Process creation (Event ID 1)
- Process termination (Event ID 5)
- File creation time changes (Event ID 2)
- Network connections (Event ID 3)
- File creation (Event ID 11)
- Registry events (IDs 12–14, according to event subtype)
- File stream hash (Event ID 15)
- DNS queries (Event ID 22)
- File delete detected (Event ID 26)

An empty exclusion rule means no explicit exclusions for that event type. It is not the same as disabling that event type. **Image loading (Event ID 7) remained disabled**, so this setup did not collect every Sysmon event type.

The configuration was applied with:

```powershell
C:\Sysmon\Sysmon64.exe -c C:\Sysmon\sysmon-config.xml
```

Sysmon reported that the configuration was validated and updated.

### 5.2 Registry event-volume problem and targeted exclusion

The Windows agent logs repeatedly reported buffer pressure:

```text
Agent buffer at 90 %.
Agent buffer is full: Events may be lost.
Agent buffer is flooded: Producing too many events.
```

A sample of Sysmon events over approximately two minutes showed high volume, especially registry activity:

| Event ID | Sample count |
|---:|---:|
| 12 | 3,903 |
| 13 | 1,099 |
| 11 | 89 |
| 26 | 68 |
| 3 | 46 |
| 1 | 20 |
| 2 | 17 |
| 5 | 17 |
| 22 | 8 |
| 15 | 1 |

These counts were a time-limited sample, not a full-day count.

The most frequent source in the sampled registry events was:

```text
C:\WINDOWS\uus\AMD64\MoUsoCoreWorker.exe
```

A frequent target was:

```text
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Wosc\Client\Persistent
```

A targeted exclusion was added to the `RegistryEvent` filter in `C:\Sysmon\sysmon-config.xml`:

```xml
<RegistryEvent onmatch="exclude">
  <TargetObject condition="begin with">HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Wosc\Client\Persistent</TargetObject>
</RegistryEvent>
```

The configuration was applied again:

```powershell
C:\Sysmon\Sysmon64.exe -c C:\Sysmon\sysmon-config.xml
```

The active configuration was checked with:

```powershell
C:\Sysmon\Sysmon64.exe -c
```

The active config hash after this change was reported as:

```text
SHA256=31D4048B6177EBFDBAB2EBBC719B7063FA2B9D9ED7FFF7DB2171050455919770
```

A later short sample showed no events matching that specific target path, which supports that the narrow exclusion was active. However, other registry activity continued, so the exclusion did **not** solve all event-volume pressure. The agent later continued to show occasional buffer warnings.

**Operational trade-off:** exclusions reduce noise and agent load but also remove matching telemetry. The exclusion is deliberately narrow; it should be documented and revisited if the lab's detection requirements change.

---

## 6. Configure the Wazuh Windows agent to collect Sysmon

### 6.1 Agent configuration change

The Windows agent configuration file is:

```text
C:\Program Files (x86)\ossec-agent\ossec.conf
```

A backup was created:

```text
C:\Program Files (x86)\ossec-agent\ossec.conf.bak
```

This `localfile` block was added to collect the Sysmon Operational event channel:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

The XML was validated as well-formed, and the block was confirmed in the file.

### 6.2 Agent service restart and checks

The Wazuh agent service was restarted after the configuration change. It was subsequently reported as running and connected to the server.

The agent log was inspected using elevated PowerShell:

```powershell
Get-Content "C:\Program Files (x86)\ossec-agent\ossec.log" -Tail 100 |
    Select-String -Pattern "Sysmon|eventchannel|error|warn|invalid|cannot|failed"
```

The log confirmed the agent was analyzing:

```text
Microsoft-Windows-Sysmon/Operational
```

It also recorded buffer warnings and later recovery messages. These warnings are relevant because the agent may lose events while its buffer is full.

The agent buffer settings present in `ossec.conf` were:

```xml
<client_buffer>
  <disabled>no</disabled>
  <queue_size>5000</queue_size>
  <events_per_second>500</events_per_second>
</client_buffer>
```

The buffer was not blindly increased. The first response was to investigate event volume and apply a narrow Sysmon exclusion.

---

## 7. Generate benign test activity on Windows

These tests were intended to generate ordinary telemetry for verification, not to simulate a real compromise.

### 7.1 Process creation test

PowerShell command:

```powershell
Start-Process notepad.exe
```

This should generate a Sysmon Event ID 1 if ProcessCreate collection is active. Event ID 1 was subsequently verified end-to-end in the lab. The record should be treated as benign test activity.

### 7.2 DNS query test

Commands used:

```powershell
Resolve-DnsName example.com
```

and later:

```powershell
Resolve-DnsName example.org
```

The `example.org` lookup generated a local Sysmon Event ID 22 record. One observed record included:

- Query name: `example.org`
- Query status: `0` (successful)
- Process image: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
- User: `soc-Target\Asha`

Event ID 22 was verified locally and in the Wazuh archive/Discover workflow.

### 7.3 File creation test

Command used:

```powershell
New-Item -Path "$env:TEMP\Sysmon-Test.txt" -ItemType File
```

The command created the test file successfully. The specific test file's corresponding Sysmon event was not established as a separate end-to-end proof in the notes, so that particular file event is not claimed as verified in Discover.

### 7.4 Network connection test

A network test was run from Windows PowerShell:

```powershell
Test-NetConnection example.com -Port 443 -InformationLevel Detailed
```

The output included a remote address of `104.20.23.154`, remote port `443`, source address `192.168.235.128`, and `TcpTestSucceeded: True`.

Another test used:

```powershell
Test-NetConnection 104.20.23.154 -Port 443 -InformationLevel Detailed
```

It also reported a successful TCP test. A local Sysmon Event ID 3 record was observed for a PowerShell TCP connection to `104.20.23.154:443`, with `Initiated=true`.

**Note:** IP addresses for public services can change over time. The test demonstrates a connection at the time it was run, not a permanent mapping between a domain and an IP.

---

## 8. Verify Sysmon locally on Windows

### 8.1 Check recent Event ID 3 — Network connection

PowerShell command:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-Sysmon/Operational'
    Id        = 3
    StartTime = (Get-Date).AddMinutes(-2)
} -MaxEvents 10 |
    Select-Object TimeCreated, Id, Message |
    Format-List
```

This returned recent local network connection events, including connections by Windows services, Edge components, DNS traffic, and background-transfer components.

### 8.2 Check recent Event ID 22 — DNS query

PowerShell command:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-Sysmon/Operational'
    Id        = 22
    StartTime = (Get-Date).AddMinutes(-2)
} -MaxEvents 5 |
    Select-Object TimeCreated, Id, Message |
    Format-List
```

This returned a successful DNS query for `example.org` from PowerShell.

### 8.3 Check Sysmon service and configuration

```powershell
Get-Service *Sysmon*
```

```powershell
C:\Sysmon\Sysmon64.exe -c
```

These checks established that Sysmon was running and that NetworkConnect collection was enabled.

---

## 9. Verify events on the Ubuntu Wazuh manager

Connect from Windows PowerShell:

```powershell
ssh asha123@192.168.235.130
```

The following commands were run in the **Ubuntu SSH shell**, not in Windows PowerShell.

### 9.1 Confirm the Windows agent is connected

```bash
sudo /var/ossec/bin/agent_control -l
```

The output showed:

```text
ID: 000, Name: ubutun (server), IP: 127.0.0.1, Active/Local
ID: 001, Name: windows-Soc-Target, IP: any, Active
```

### 9.2 Confirm Sysmon Event ID 3 reaches the raw archive

```bash
sudo grep '"eventID":"3"' /var/ossec/logs/archives/archives.json | tail -5
```

This returned Sysmon network connection records from `windows-Soc-Target`.

A narrower query was also used:

```bash
sudo grep -F '"eventID":"3"' /var/ossec/logs/archives/archives.json |
    grep -F '104.20.23.154' |
    tail -5
```

That query was used during one test; whether a particular IP appears depends on whether that exact connection was collected in the relevant records.

### 9.3 Check recent archive-file size

```bash
sudo ls -lh /var/ossec/logs/archives/
```

At one check, `archives.json` was approximately 376 MB, showing that raw archive logging was generating a substantial amount of data. This is a snapshot, not a current size guarantee.

### 9.4 Inspect the most recent raw records

```bash
sudo tail -n 3 /var/ossec/logs/archives/archives.json
```

This showed recent registry events from `MoUsoCoreWorker.exe`, reinforcing that routine registry activity was a significant source of event volume.

---

## 10. Wazuh Dashboard verification and the Alerts-vs-Archives issue

### 10.1 The important difference

**`wazuh-alerts-*`**
- Contains events that the Wazuh analysis engine turns into alerts.
- Alert records typically include rule details such as rule ID, level, and description.
- Useful for reviewing detections and prioritizing investigations.

**`wazuh-archives-*`**
- Contains collected raw event records when archive logging is enabled and those records are successfully indexed.
- Includes routine activity that may not trigger a Wazuh alert.
- Useful for broad event hunting and investigating process, DNS, and network telemetry.

A Sysmon event is not automatically a Wazuh alert simply because Sysmon records it. For an event to appear in the alerts data view, it must be processed by a rule that generates an alert at the configured threshold.

### 10.2 What went wrong during the search

At one point, Discover was set to:

```text
wazuh-alerts-*
```

The query was:

```text
data.win.system.eventID:3
```

Discover showed **No Results**. This initially made it look as if Event ID 3 was missing.

The event was already present in the manager's raw archive, so the search was repeated in the correct data view:

```text
wazuh-archives-*
```

with the query:

```text
data.win.system.eventID:3
```

The event then appeared. This was a data-view selection issue for the successful final verification; no Sysmon or Filebeat configuration change was needed to make this already-indexed record appear in Discover.

### 10.3 Expanded Discover record: verified Event ID 3

The expanded event showed:

| Field | Value |
|---|---|
| `@timestamp` | `Oct 22, 2026 @ 08:07:29.362` |
| Index | `wazuh-archives-4.x-2026.10.22` |
| Agent name | `windows-Soc-Target` |
| Agent ID | `001` |
| Agent IP | `192.168.235.128` |
| Host | `soc-Target` |
| Provider | `Microsoft-Windows-Sysmon` |
| Channel | `Microsoft-Windows-Sysmon/Operational` |
| Event ID | `3` |
| Event record ID | `3982790` |
| Event time (`utcTime`) | `2026-10-22 07:03:43.763` |
| Process image | `C:\Windows\System32\svchost.exe` |
| User | `NT AUTHORITY\NETWORK SERVICE` |
| Protocol | `tcp` |
| Initiated | `true` |
| Source IP | `192.168.235.128` |
| Source port | `61166` |
| Destination IP | `2.21.64.142` |
| Destination hostname | `a2-21-64-142.deploy.static.akamaitechnologies.com` |
| Destination port | `80` |
| Destination service | `http` |
| Decoder | `windows_eventchannel` |
| Location | `EventChannel` |

This proves that this Sysmon Event ID 3 record was indexed and searchable in Discover. The connection is ordinary telemetry by itself and is **not proof of malicious behavior**.

The `utcTime` in the Windows event and the `@timestamp` in Discover are different timestamps: the former is the event's reported time, while the latter reflects the record timestamp used in the archive. The observed difference should not be interpreted as a precise, universal ingestion delay from one record alone.

---

## 11. Filebeat and indexer troubleshooting

The reason for the earlier empty Discover results was initially unclear, so several service and logging checks were performed. The final successful Discover query established that the event was present in the archive index.

### 11.1 Filebeat configuration

Relevant configuration in `/etc/filebeat/filebeat.yml`:

```yaml
filebeat.modules:
  - module: wazuh
    alerts:
      enabled: true
    archives:
      enabled: true

logging.level: info
logging.to_files: true
logging.files:
  path: /var/log/filebeat
  name: filebeat
  keepfiles: 7
```

The output used HTTPS to the local indexer at `127.0.0.1:9200` and referenced variables for the configured username and password. Credentials were not printed or included in this report.

### 11.2 Configuration and output tests

Commands run on Ubuntu:

```bash
sudo filebeat test config -c /etc/filebeat/filebeat.yml
```

Output:

```text
Config OK
```

Then:

```bash
sudo filebeat test output
```

The test reported:
- URL parse successful
- Host lookup successful
- TCP dial successful
- TLS handshake successful
- Server response successful
- Indexer version `7.10.2`

### 11.3 Service status checks

```bash
sudo systemctl is-active wazuh-indexer
```

returned:

```text
active
```

```bash
sudo systemctl is-active filebeat
```

returned:

```text
active
```

The combined check:

```bash
sudo systemctl is-active wazuh-indexer filebeat
```

returned `active` for both services.

### 11.4 Filebeat log checks

Commands used:

```bash
sudo grep -Ei 'error|failed|retry|bulk|reject' /var/log/filebeat/filebeat | tail -20
```

```bash
sudo grep -E 'ERROR|WARN' /var/log/filebeat/filebeat | tail -10
```

```bash
sudo grep -Ei 'wazuh-archives|archives|failed|error|bulk|reject' /var/log/filebeat/filebeat | tail -15
```

At one point, the log showed historical connection-refused errors around `2026-10-22T06:08–06:10Z`:

```text
Failed to connect to backoff(elasticsearch(https://127.0.0.1:9200)):
dial tcp 127.0.0.1:9200: connect: connection refused
```

Later, the output test succeeded, both services were active, and the above filtered log checks returned no lines. Therefore, the connection-refused messages were historical in the output inspected; they did not establish a current connection failure.

### 11.5 Other diagnostic checks

```bash
sudo journalctl -u wazuh-indexer --since "30 minutes ago" --no-pager | tail -20
```

returned:

```text
-- No entries --
```

This means no journal entries matched that window; it does not prove the indexer is healthy or unhealthy.

A search for likely credentials in `/var/ossec/etc/ossec.conf` returned no matching top-level entries:

```bash
sudo grep -nE '^[[:space:]]*indexer:|^[[:space:]]*username:|^[[:space:]]*password:' /var/ossec/etc/ossec.conf
```

No credentials were exposed. Attempts to query the indexer directly with `curl` were not successful because the Filebeat YAML used variable placeholders `${username}` and `${password}` and the actual credentials were not established in the shell command. No password should be shared to troubleshoot this.

**Conclusion:** the final event visibility issue was resolved by selecting the correct data view. Filebeat/indexer service checks were still useful to establish that the current output path was reachable, but the logs alone did not prove whether any specific event had been indexed.

---

## 12. What was verified and what was not

| Item | Status | Evidence / limitation |
|---|---|---|
| Sysmon installed | Verified | Installer output and running service |
| Sysmon Operational log enabled | Verified | `Get-WinEvent -ListLog` |
| Sysmon configuration applied | Verified | Sysmon config validation and `-c` output |
| Windows agent online | Verified | `agent_control -l` and agent logs |
| Sysmon channel configured in agent | Verified | `ossec.conf` block and agent log |
| Event ID 1 — Process creation | Verified end-to-end | Previously confirmed in local Sysmon, raw archive, and Discover |
| Event ID 22 — DNS query | Verified end-to-end | `example.org` query and Discover/archive evidence |
| Event ID 3 — Network connection | **Verified end-to-end** | Local Sysmon, raw archive, expanded Discover record |
| Event ID 11 — File creation | Observed in sampled event counts | A specific test file's event is not claimed as verified end-to-end |
| Custom Sysmon-specific Wazuh alert rule | Not created/verified | Day 3 verified raw Sysmon collection; this is not the same as creating a custom detection |
| All Sysmon event types collected | No | Image loading/Event ID 7 was disabled |
| No event loss | Not established | Agent buffer-full/flooded warnings indicate potential event loss |
| Registry noise fully resolved | No | Narrow exclusion applied; other registry event volume remained |
| Every Event ID 3 in Discover | Not established | Specific records were verified, not every generated event |

---

## 13. Were custom alerts created?

**No custom Wazuh rule was created as part of the documented Day 3 work.**

The Day 3 objective was to collect and verify Sysmon telemetry. The lab also generated benign Windows events and observed existing Wazuh alerts for Windows Security events on Day 2, including:

- Event ID 4624: successful logon — Wazuh rule `60118`, level 3.
- Event ID 4625: failed logon — Wazuh rule `60122`, level 5.
- Event ID 4688: process creation auditing — Wazuh rule `67027`, level 3 was observed for a process-created record.
- Event ID 4672: special privileges assigned — Wazuh rule `67028`, level 3.

Those are existing rule matches from the earlier Windows Security telemetry work, not new Sysmon rules created on Day 3.

For Sysmon Event ID 3, the record was found in Archives. No custom rule was written to turn every network connection into an alert, and that would usually be noisy. A future detection task could define a narrow, testable rule for a suspicious pattern, then validate it with Wazuh's rule-testing tools and a controlled lab test. That would be a separate step, not something to claim was completed here.

---

## 14. Problems encountered and resolutions

### Problem 1 — Sysmon was installed with default settings

**Symptom:** Network connection logging was initially disabled.

**Action:** Created and applied a Sysmon configuration that enabled the desired network, process, DNS, file, and registry categories while leaving image loading disabled.

**Result:** Sysmon confirmed NetworkConnect enabled, and local Event ID 3 records appeared.

### Problem 2 — Wazuh agent was not initially configured for the Sysmon channel

**Symptom:** Sysmon records existed locally but were not initially visible in the Wazuh event workflow.

**Action:** Added the Sysmon `eventchannel` `localfile` block to the Windows agent configuration, validated XML, and restarted the agent.

**Result:** Agent logs showed it analyzing the Sysmon Operational channel, and Sysmon events appeared in the manager's raw archive.

### Problem 3 — Agent buffer reached capacity

**Symptom:** Logs reported 90% buffer, buffer full, and event flood warnings.

**Likely contributor:** A high rate of Sysmon registry activity, particularly events associated with `MoUsoCoreWorker.exe`.

**Action:** Inspected event counts and targets, then added a narrow exclusion for `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Wosc\Client\Persistent`.

**Result:** The matching target stopped appearing in a subsequent short sample, but other registry activity and occasional buffer warnings remained. This is a known limitation.

### Problem 4 — Event ID 3 appeared missing from Discover

**Symptom:** Search returned no results while the data view was `wazuh-alerts-*`.

**Action:** Switched to `wazuh-archives-*` and searched `data.win.system.eventID:3`.

**Result:** The expanded Event ID 3 record appeared in `wazuh-archives-4.x-2026.10.22`.

### Problem 5 — Historical Filebeat connection-refused errors

**Symptom:** Filebeat logs contained errors connecting to `https://127.0.0.1:9200` around 06:08–06:10 UTC.

**Checks:** Filebeat output test, Filebeat service status, and indexer service status.

**Result:** The output test succeeded and both services were active at the time of the later checks. The historical errors were not proof of an ongoing failure.

---

## 15. Evidence index

Screenshots are in [`../screenshots/`](../screenshots/):

1. `day3-sysmon-service.png`: Sysmon service running.
2. `day3-sysmon-config.png`: active Sysmon configuration showing NetworkConnect enabled.
3. `day3-wazuh-agent-sysmon-channel.png`: agent configuration or log showing Sysmon channel collection.
4. `day3-sysmon-event22-discover.png`: Event ID 22 DNS query in Discover.
5. `day3-sysmon-event1-discover.png`: Event ID 1 process creation in Discover.
6. `day3-sysmon-event3-discover.png`: Event ID 3 in `wazuh-archives-*`, with expanded fields visible.
7. `day3-agent-buffer-warning.png`: buffer warnings.

No passwords, private keys or tokens appear in this report or the screenshots.

---

## 16. Commands reference — grouped by VM

### Windows 11 SOC Target — PowerShell (Administrator)

**Sysmon installation and status**

```powershell
C:\Sysmon\Sysmon64.exe -accepteula -i
Get-Service *Sysmon*
Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational'
Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' |
    Select-Object LogName, IsEnabled, RecordCount
C:\Sysmon\Sysmon64.exe -c
```

**Apply Sysmon configuration**

```powershell
C:\Sysmon\Sysmon64.exe -c C:\Sysmon\sysmon-config.xml
```

**Generate benign test activity**

```powershell
Start-Process notepad.exe
Resolve-DnsName example.com
Resolve-DnsName example.org
New-Item -Path "$env:TEMP\Sysmon-Test.txt" -ItemType File
Test-NetConnection example.com -Port 443 -InformationLevel Detailed
Test-NetConnection 104.20.23.154 -Port 443 -InformationLevel Detailed
```

**Inspect local Sysmon Event ID 3**

```powershell
Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-Sysmon/Operational'
    Id        = 3
    StartTime = (Get-Date).AddMinutes(-2)
} -MaxEvents 10 |
    Select-Object TimeCreated, Id, Message |
    Format-List
```

**Inspect local Sysmon Event ID 22**

```powershell
Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-Sysmon/Operational'
    Id        = 22
    StartTime = (Get-Date).AddMinutes(-2)
} -MaxEvents 5 |
    Select-Object TimeCreated, Id, Message |
    Format-List
```

**Inspect agent logs**

```powershell
Get-Content "C:\Program Files (x86)\ossec-agent\ossec.log" -Tail 100 |
    Select-String -Pattern "Sysmon|eventchannel|error|warn|invalid|cannot|failed"
```

**SSH from Windows PowerShell to Ubuntu**

```powershell
ssh asha123@192.168.235.130
```

### Ubuntu Wazuh server — SSH shell

**Check agent connection**

```bash
sudo /var/ossec/bin/agent_control -l
```

**Check raw Sysmon Event ID 3 records**

```bash
sudo grep '"eventID":"3"' /var/ossec/logs/archives/archives.json | tail -5
```

**Check an Event ID 3 record by destination IP**

```bash
sudo grep -F '"eventID":"3"' /var/ossec/logs/archives/archives.json |
    grep -F '104.20.23.154' |
    tail -5
```

**Inspect archive size and latest records**

```bash
sudo ls -lh /var/ossec/logs/archives/
sudo tail -n 3 /var/ossec/logs/archives/archives.json
```

**Validate Filebeat config and output**

```bash
sudo filebeat test config -c /etc/filebeat/filebeat.yml
sudo filebeat test output
```

**Check services**

```bash
sudo systemctl is-active wazuh-indexer
sudo systemctl is-active filebeat
sudo systemctl is-active wazuh-indexer filebeat
```

**Review Filebeat log errors and warnings**

```bash
sudo grep -Ei 'error|failed|retry|bulk|reject' /var/log/filebeat/filebeat | tail -20
sudo grep -E 'ERROR|WARN' /var/log/filebeat/filebeat | tail -10
sudo grep -Ei 'wazuh-archives|archives|failed|error|bulk|reject' /var/log/filebeat/filebeat | tail -15
```

**Inspect indexer journal for the last 30 minutes**

```bash
sudo journalctl -u wazuh-indexer --since "30 minutes ago" --no-pager | tail -20
```

**Inspect the manager configuration for matching top-level indexer/credential keys**

```bash
sudo grep -nE '^[[:space:]]*indexer:|^[[:space:]]*username:|^[[:space:]]*password:' /var/ossec/etc/ossec.conf
```

The last command returned no output. Do not infer credentials from this and do not expose credentials.

### Wazuh Dashboard — Discover

1. Open `https://192.168.235.130`.
2. Go to **Discover**.
3. Select data view `wazuh-archives-*` for raw Sysmon event hunting.
4. Set a suitable time range, such as **Last 7 days**.
5. Search:

```text
data.win.system.eventID:3
```

6. Expand a result and check provider, channel, agent, timestamp, process, protocol, source/destination IPs, and ports.

For alert triage, use `wazuh-alerts-*`. Do not expect every raw Sysmon event to appear there.

---

## 17. Day 3 conclusion

**Day 3's primary goal is complete:** Sysmon was installed and configured, the Wazuh agent collected its Operational channel, and Event ID 3 was verified in the Wazuh raw archive and Discover.

The main troubleshooting lessons were:

1. Configure the correct Windows event channel in the Wazuh agent.
2. Validate telemetry at each stage: Windows event log → Wazuh raw archive → indexed Discover record.
3. Use `wazuh-archives-*` for raw event hunting and `wazuh-alerts-*` for rule-generated alerts.
4. Treat agent-buffer warnings as a real collection-quality concern.
5. Use narrow exclusions and document the visibility trade-off rather than suppressing broad categories blindly.
6. Do not interpret an ordinary network connection or an ATT&CK tag as proof of malicious activity.

**Remaining follow-up before considering the telemetry pipeline fully hardened:** continue monitoring buffer pressure, assess remaining registry-event volume, and confirm the lab's retention/storage plan. The verified Event ID 3 record is proof of successful collection and indexing for that record, not proof that no events were lost.

No custom Sysmon-specific Wazuh detection rule was created during this documented Day 3 work.
