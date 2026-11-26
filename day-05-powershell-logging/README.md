# Day 5: PowerShell Logging and Wazuh Event Collection

**Date:** 29 October 2026 · **Status:** Complete. One limitation documented (exact test marker not found in the archive).

## Objective and lab environment

Enable Windows PowerShell Script Block Logging, configure the Wazuh agent to collect the PowerShell Operational event channel, restart the agent, and verify that Event ID 4104 records reach the Wazuh manager.

- Wazuh: 4.14.8, all-in-one Ubuntu server (`ubutun`)
- Windows endpoint: Windows 11 VM (`soc-Target`)
- Wazuh agent: `windows-Soc-Target`, agent ID `001`
- Windows IP recorded during this task: `192.168.235.130`
- Ubuntu manager IP used for SSH: `192.168.235.129`

These are the values recorded during the lab. They may change if the VM network is reconfigured.

## 1. Check the PowerShell Operational channel

**Run on:** Windows 11 endpoint, PowerShell.

```powershell
Get-WinEvent -ListLog 'Microsoft-Windows-PowerShell/Operational' | Select-Object LogName, IsEnabled, RecordCount, LastWriteTime
```

**Observed:** `IsEnabled=True`; the channel had 906 records at the time. This confirmed that the channel was enabled locally, not yet that Wazuh was collecting it.

## 2. Check PowerShell version

**Run on:** Windows 11 endpoint, PowerShell.

```powershell
$PSVersionTable
```

The version recorded during the task was `5.1.26100.8875`.

## 3. Investigate Script Block Logging policy

**Run on:** Windows 11 endpoint, PowerShell.

```powershell
Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' | Select-Object EnableScriptBlockLogging
```

**Problem:** Initially, the policy registry key/value was absent.

Check applied computer Group Policy:

```powershell
gpresult /scope computer /v
```

**Observed:** No applied Group Policy Objects were shown as configuring this setting; Local Group Policy was also empty.

### Resolution — enable Script Block Logging

**Run on:** Windows 11 endpoint, elevated PowerShell (Run as Administrator).

```powershell
New-Item -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Force | Out-Null; New-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Name EnableScriptBlockLogging -PropertyType DWord -Value 1 -Force
```

**Observed:** The command created the policy path/value and returned `EnableScriptBlockLogging : 1`.

Verify:

```powershell
Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' | Select-Object EnableScriptBlockLogging
```

**Observed:** `EnableScriptBlockLogging` returned `1`.

## 4. Run a benign PowerShell test

**Run on:** Windows 11 endpoint, PowerShell.

```powershell
Write-Output "WAZUH_DAY5_POWERSHELL_TEST_20261029"
```

**Observed:** The marker printed in the console.

**Limitation:** The exact marker was not subsequently found in the Wazuh archive search, so the marker itself is not claimed as correlated. Other PowerShell 4104 records were verified separately (sections 5 and 11).

## 5. Verify local Event ID 4104

**Run on:** Windows 11 endpoint, PowerShell.

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104; StartTime=(Get-Date).AddMinutes(-10)} -MaxEvents 5 | Select-Object TimeCreated, Id, Message
```

**Observed:** Recent Event ID `4104` records were returned, with displayed times including `18:07:23`, `18:06:48`, and `18:05:54`. One recent event included the command used to check `EnableScriptBlockLogging`. This verified local Script Block Logging activity.

## 6. Back up the Wazuh agent configuration

**Run on:** Windows 11 endpoint, PowerShell.

```powershell
Copy-Item 'C:\Program Files (x86)\ossec-agent\ossec.conf' 'C:\Program Files (x86)\ossec-agent\ossec.conf.day5-backup'
```

**Observed:** The backup existed and its recorded size was 10,272 bytes.

## 7. Inspect existing agent configuration

**Run on:** Windows 11 endpoint, PowerShell.

```powershell
Get-Content 'C:\Program Files (x86)\ossec-agent\ossec.conf'
```

**Finding:** Existing event-channel entries included Application, Sysmon Operational, Security, and System, plus the active-response log. There was no `Microsoft-Windows-PowerShell/Operational` entry.

**Problem:** The endpoint was producing PowerShell events locally, but the Wazuh agent had not been configured to collect that channel.

## 8. Add PowerShell Operational event collection

**Run on:** Windows 11 endpoint, PowerShell.

The following XML-aware command added the entry only if it did not already exist:

```powershell
$path = 'C:\Program Files (x86)\ossec-agent\ossec.conf'; $xml = [xml](Get-Content $path -Raw); $entry = $xml.ossec_config.localfile | Where-Object { $_.location -eq 'Microsoft-Windows-PowerShell/Operational' }; if ($entry) { 'PowerShell event collection is already configured; no change made.' } else { $new = $xml.CreateElement('localfile'); $loc = $xml.CreateElement('location'); $loc.InnerText = 'Microsoft-Windows-PowerShell/Operational'; $fmt = $xml.CreateElement('log_format'); $fmt.InnerText = 'eventchannel'; [void]$new.AppendChild($loc); [void]$new.AppendChild($fmt); [void]$xml.ossec_config.AppendChild($new); $xml.Save($path); 'PowerShell event collection entry added.' }
```

**Observed:** `PowerShell event collection entry added.`

The resulting XML entry:

```xml
<localfile>
  <location>Microsoft-Windows-PowerShell/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

Verify the entry:

```powershell
Select-String -Path 'C:\Program Files (x86)\ossec-agent\ossec.conf' -Pattern 'Microsoft-Windows-PowerShell/Operational' -Context 1,2
```

**Observed:** Output showed the `localfile` entry, the PowerShell Operational channel, and `eventchannel` format.

## 9. Restart and verify the Wazuh agent

**Run on:** Windows 11 endpoint, elevated PowerShell.

```powershell
Restart-Service -Name WazuhSvc
```

The command returned without an error.

```powershell
Get-Service -Name WazuhSvc | Select-Object Name, Status, StartType
```

**Observed:** `WazuhSvc`, `Running`, `Automatic`.

## 10. Check manager archive settings

**Run on:** Ubuntu Wazuh manager (`ubutun`), using the lab SSH session or local terminal.

The manager configuration `/var/ossec/etc/ossec.conf` showed:

```xml
<logall>no</logall>
<logall_json>yes</logall_json>
```

The archive directory contained `archives.json` (approximately 1.3 GB) and `archives.log` (0 bytes) at inspection time. The JSON archive was therefore used for the following search; the empty text archive should not be mistaken for an empty JSON archive.

## 11. Search manager archives for PowerShell events

**Run on:** Ubuntu Wazuh manager.

```bash
sudo grep -F 'Microsoft-Windows-PowerShell/Operational' /var/ossec/logs/archives/archives.json | tail -n 5
```

**Observed:** Matching records were returned for agent `001`, endpoint IP `192.168.235.130`, decoder `windows_eventchannel`, location `EventChannel`, channel `Microsoft-Windows-PowerShell/Operational`, and Event ID `4104`.

One returned record had event record ID `1759` and script block text containing:

```powershell
Get-Service -Name WazuhSvc | Select-Object Name, Status, StartType
```

This is evidence that PowerShell Operational Event ID 4104 records reached the Wazuh manager archive.

### Search specifically for the benign marker

**Run on:** Ubuntu Wazuh manager.

```bash
sudo grep -F 'WAZUH_DAY5_POWERSHELL_TEST_20261029' /var/ossec/logs/archives/archives.json | grep -F '"agent":{"id":"001"'
```

**Observed:** No output.

**Limitation:** The marker printed locally, but the exact text was not found in this archive search. The collection pipeline was independently verified through other Event ID 4104 records, so these are two separate findings.

## 12. Verify the Wazuh dashboard alert

A PowerShell event was visible in the Wazuh dashboard. Details provided during the task:

| Field | Observed value |
|---|---|
| Index | `wazuh-alerts-4.x-2026.10.29` |
| Agent ID | `001` |
| Agent name | `windows-Soc-Target` |
| Agent IP | `192.168.235.130` |
| Computer | `soc-Target` |
| Channel | `Microsoft-Windows-PowerShell/Operational` |
| Event ID | `4104` |
| Event record ID | `1708` |
| Decoder | `windows_eventchannel` |
| Rule ID | `91816` |
| Rule description | `Powershell script querying system environment variables` |
| Rule level | `4` |
| MITRE ATT&CK ID | `T1082` |
| Tactic | `Discovery` |
| Technique | `System Information Discovery` |
| Event system time | `2026-10-29T18:50:46.9090185Z` |
| Dashboard timestamp | `Oct 29, 2026 @ 18:50:44.939` |

The event's `scriptBlockText` contained:

```powershell
secedit /export /cfg $env:TEMP\secpol.cfg; Get-Content $env:TEMP\secpol.cfg | Select-String ResetLockoutCount; Remove-Item $env:TEMP\secpol.cfg
```

**Interpretation:** Wazuh received a PowerShell 4104 event and generated alert rule `91816`. The rule description and ATT&CK mapping are Wazuh metadata. An alert alone does not prove malicious activity. The displayed command exported local security policy to a temporary file, searched it for `ResetLockoutCount`, and removed the temporary file.

---

## Problems encountered and resolutions

1. **Script Block Logging policy was absent.** The registry policy value was initially missing. `gpresult /scope computer /v` did not show an applied GPO configuring it, and Local Group Policy was empty. We created the policy registry path and set `EnableScriptBlockLogging` to DWORD `1`. We read the value back and verified local 4104 events.
2. **Wazuh agent was not collecting the PowerShell Operational channel.** The existing configuration included other event channels but not PowerShell Operational. We backed up `ossec.conf`, added a `localfile` entry with `eventchannel`, verified the XML, restarted `WazuhSvc`, and confirmed it was running.
3. **The exact benign marker was not found in archives.** The console printed the marker, but the exact archive search returned no output. We did not claim marker correlation. Instead, we verified other PowerShell 4104 records from agent `001` and a corresponding dashboard alert.
4. **The text archive was empty while JSON archive records existed.** The manager settings showed `<logall>no</logall>` and `<logall_json>yes</logall_json>`. `archives.log` was 0 bytes while `archives.json` contained records. We used `archives.json` for verification.

## Day 5 result

**Verified**
- PowerShell Operational channel was enabled.
- Script Block Logging policy was set to `1`.
- Local Windows Event ID 4104 records were present.
- Wazuh agent configuration included the PowerShell Operational event channel.
- Wazuh agent service restarted and was running.
- Manager `archives.json` contained PowerShell Operational Event ID 4104 records from agent `001`.
- A PowerShell 4104 alert was visible in the dashboard (rule `91816`, level `4`).

**Not verified**
- The exact marker `WAZUH_DAY5_POWERSHELL_TEST_20261029` was not found in the archive search.

**Conclusion:** Day 5 established and verified the PowerShell Script Block Logging collection path from the Windows endpoint to the Wazuh manager. The exact benign marker test remains an acknowledged limitation.

## Evidence

![PowerShell Operational channel enabled](screenshots/01-powershell-channel.png)
*Step 1: `Microsoft-Windows-PowerShell/Operational` reports `IsEnabled=True`.*

![Script Block Logging policy value](screenshots/02-script-block-policy.png)
*Step 3: `EnableScriptBlockLogging` reads back as `1`.*

![Local Event ID 4104 records](screenshots/03-local-event-4104.png)
*Step 5: recent Event ID 4104 records on the endpoint.*

![ossec.conf with the PowerShell localfile entry](screenshots/04-wazuh-agent-config.png)
*Step 8: the new `localfile` entry with `eventchannel` format.*

![WazuhSvc running](screenshots/05-wazuh-service-running.png)
*Step 9: `WazuhSvc` Running, Automatic.*

![PowerShell Operational 4104 records in archives.json](screenshots/06-manager-archives-4104.png)
*Step 11: PowerShell Operational records for agent `001` in the manager archive.*

![Dashboard alert for rule 91816](screenshots/07-dashboard-alert-91816.png)
*Step 12: dashboard alert showing agent `001`, Event ID 4104 and rule `91816`.*

## Skills demonstrated

PowerShell Script Block Logging · Windows registry policy · Wazuh agent configuration (`localfile`, `eventchannel`) · archive versus alert verification · honest handling of a failed correlation test
