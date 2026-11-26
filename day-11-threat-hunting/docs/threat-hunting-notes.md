# Day 11 — Threat Hunting Notes

## Objective

Review endpoint telemetry for suspicious process and network activity, correlate observations with Windows service and registry context, and distinguish verified facts from hypotheses.

## Environment

- Endpoint: `windows-Soc-Target` / `SOC-TARGET`
- Windows endpoint IP: `192.168.235.130`
- Wazuh manager: `192.168.235.129`
- Wazuh agent ID: `001`
- Log source: `/var/ossec/logs/archives/archives.json`
- Sysmon channel: `Microsoft-Windows-Sysmon/Operational`

## Data reviewed

Sysmon Event IDs 1, 3, 11, 12 and 13 were queried in the Wazuh JSON archive.

- Event ID 1: process creation
- Event ID 3: network connection
- Event ID 11: file creation
- Event IDs 12 and 13: registry object/value activity

The archive was configured with `logall_json=yes`. The agent was active during the investigation.

## Hunting observations

### 1. Process creation and analyst activity

Two Sysmon Event ID 1 records showed `sudo.exe` launched from Windows PowerShell by `soc-Target\Asha`:

- `2026-11-14 16:44:08.194 UTC`
- `2026-11-14 16:47:52.981 UTC`

The command line was:

`"...\sudo.exe" /var/ossec/bin/agent_control -lc`

The recorded SHA-256 was:

`91739478BE752086CD1A0C3C88CA3D84397E4DECAD1338F1B72E200F0E44614D`

This activity aligns with the analyst's attempts to run a Linux command in Windows PowerShell. Windows reported that sudo was disabled. In this context, the process is explained by the lab operator's activity and is not treated as a malicious indicator.

![Wazuh agent service running; `sudo` attempts in PowerShell return "Sudo is disabled on this machine"](../screenshots/01-wazuh-agent-and-sudo-attempt.png)
*Wazuh agent service running; `sudo` attempts in PowerShell return "Sudo is disabled on this machine"*


Other observed processes included Edge utility processes, `UsoClient`, `MoUsoCoreWorker`, `svchost`, `taskhostw`, `RuntimeBroker`, `SearchProtocolHost` and `sppsvc`. Their names alone do not establish benignness or maliciousness.

### 2. Outbound network activity

Sysmon Event ID 3 records showed repeated connections associated with:

- Process: `C:\Windows\System32\svchost.exe`
- PID: `2480`
- User: `NT AUTHORITY\NETWORK SERVICE`
- Source: `192.168.235.130`
- Destination IP: `185.21.255.245`
- Destination hostname: `no-ptr.cilix.cloud`
- Destination port: `80/TCP`

There were 25 matching Event ID 3 records in the queried data, across approximately `2026-11-14 16:36:09 UTC` to `17:00:50 UTC`. These are 25 event records; they should not be described as 25 distinct TCP sessions without further evidence.

On the Windows endpoint, a service lookup associated PID 2480 with:

- Service: `DoSvc`
- Display name: `Delivery Optimization`
- State: `Running`
- Service account: `NT AUTHORITY\NetworkService`

This strongly associates the observed network process with the Windows Delivery Optimization service.

![Service lookup: PID 2480 = `DoSvc` (Delivery Optimization), Running, NT Authority\NetworkService](../screenshots/02-pid2480-maps-to-dosvc.png)
*Service lookup: PID 2480 = `DoSvc` (Delivery Optimization), Running, NT Authority\NetworkService*


### 3. Corroborating Delivery Optimization context

Sysmon Event IDs 11, 12 and 13 records associated with the same process GUID/PID showed activity under Delivery Optimization registry paths, including swarm/job and cache-related values.

`Get-DeliveryOptimizationStatus` returned a background caching job with:

- Status: `Caching`
- Priority: `Background`
- File size: `208,393,552` bytes
- Total bytes downloaded: `208,393,552`
- Bytes from peers: `0`
- Bytes from Internet peers: `0`
- Bytes from HTTP: `208,393,552`
- Bytes from cache server: `208,393,552`
- Download duration: `00:04:31.908`

This is consistent with Delivery Optimization managing a background caching job. `BytesFromCacheServer` equalled the full file size, so Delivery Optimization reported the content as coming from a cache server over HTTP. That fits a cache or CDN node, but it does not identify which server. It does **not** prove that `185.21.255.245` supplied the file or establish the reputation of that IP/domain.

![`Get-DeliveryOptimizationStatus`: background caching job, all bytes over HTTP from a cache server, none from peers](../screenshots/04-delivery-optimization-status.png)
*`Get-DeliveryOptimizationStatus`: background caching job, all bytes over HTTP from a cache server, none from peers*


### 4. Missing corroborating telemetry

A matching Sysmon Event ID 1 process-creation record for PID 2480 / the network event's process GUID was not found in the queried archive. A CIM query returned PID 2480, but `ExecutablePath` and `CommandLine` were blank.

![CIM query for PID 2480 returns blank ExecutablePath and CommandLine](../screenshots/03-cim-blank-path-and-cmdline.png)
*CIM query for PID 2480 returns blank ExecutablePath and CommandLine*


The Delivery Optimization provider was registered and linked to the Application log, but no matching Application provider events were returned for the queried time window. No separate Delivery Optimization Operational log was exposed by the checks performed.

![Delivery Optimization providers are registered to the Application log; the filtered query for 16:30–17:10 returned nothing](../screenshots/05-do-provider-and-application-log.png)
*Delivery Optimization providers are registered to the Application log; the filtered query for 16:30–17:10 returned nothing*


These are evidence gaps. They do not disprove the service association established by the service lookup and other contextual telemetry.

## Hunting assessment

The strongest supported explanation for the observed connection is Windows Delivery Optimization background activity. The destination IP `185.21.255.245` and hostname `no-ptr.cilix.cloud` remain unverified contextual indicators. The collected evidence does not establish that they are malicious, nor does it establish that they are trustworthy.

No evidence in the reviewed records proves endpoint compromise. This conclusion is limited to the telemetry and time ranges examined; it is not proof that no other malicious activity occurred.

## Limitations

- Sysmon Event ID 3 is observational and does not explain whether a connection is malicious.
- The 25 matching network events are event records, not necessarily unique sessions.
- The process creation event and command line for PID 2480 were not recovered.
- The Delivery Optimization Application log query returned no matching records.
- No reliable reputation verdict for the destination IP/domain was established during this investigation.
- Archive buffer warnings were observed previously in the lab; historical event completeness should not be assumed.

## Analyst conclusion

Classify the network observation as **unverified / requiring context**, not as a confirmed malicious IOC. Do not block the IP or disable Delivery Optimization solely on the evidence collected here. Preserve the observation and revisit it if additional reputation, file, proxy, DNS or endpoint evidence becomes available.
