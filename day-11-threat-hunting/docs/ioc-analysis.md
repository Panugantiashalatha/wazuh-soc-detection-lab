# Day 11 — IOC Analysis

## Scope

This document records indicators observed during the Day 11 threat hunt and distinguishes raw observations from validated malicious indicators.

## Indicator register

| Indicator | Type | Observed context | Assessment |
|---|---|---|---|
| `185.21.255.245` | IPv4 address | Destination of Sysmon Event ID 3 records attributed to `svchost.exe` PID 2480, TCP port 80 | Unverified. No reliable reputation verdict or evidence of malicious activity was established. |
| `no-ptr.cilix.cloud` | Hostname | Destination hostname associated with the same network records | Unverified. Hostname alone does not establish ownership, legitimacy or maliciousness. |
| `C:\Windows\System32\svchost.exe` | Process path | PID 2480; service lookup mapped PID to Delivery Optimization (`DoSvc`) | Contextually consistent with a Windows service. The path/name alone is not proof of integrity. |
| `DoSvc` / `Delivery Optimization` | Windows service | Running as `NT AUTHORITY\NETWORK SERVICE`, PID 2480 | Strong local context for the observed process/network activity. Not an IOC by itself. |
| `91739478BE752086CD1A0C3C88CA3D84397E4DECAD1338F1B72E200F0E44614D` | SHA-256 | Sysmon Event ID 1 hash for `sudo.exe` launched by the lab operator | Explained by the operator's attempted Linux command in Windows PowerShell. Not treated as a malicious IOC in this investigation. |

## Correlation for the outbound destination

The archive contained 25 Sysmon Event ID 3 records to `185.21.255.245:80` associated with `svchost.exe` PID 2480 and `NT AUTHORITY\NETWORK SERVICE`.

A Windows service query mapped PID 2480 to the running `DoSvc` (Delivery Optimization) service. Sysmon registry events for the same process context referenced Delivery Optimization swarm/job and cache-related registry paths. The Delivery Optimization status query showed a background caching job.

![Service lookup: PID 2480 = `DoSvc` (Delivery Optimization), Running, NT Authority\NetworkService](../screenshots/02-pid2480-maps-to-dosvc.png)
*Service lookup: PID 2480 = `DoSvc` (Delivery Optimization), Running, NT Authority\NetworkService*


![`Get-DeliveryOptimizationStatus`: background caching job, all bytes over HTTP from a cache server, none from peers](../screenshots/04-delivery-optimization-status.png)
*`Get-DeliveryOptimizationStatus`: background caching job, all bytes over HTTP from a cache server, none from peers*


Together, these observations support a Delivery Optimization explanation for the local process activity. They do not identify the remote server's operator, prove the remote IP delivered the cached content, or provide a threat-intelligence verdict.

## Confidence and disposition

- **Local process/service attribution:** High confidence that PID 2480 was associated with the running Delivery Optimization service at the time of the service query.
- **Explanation of network activity:** Moderate confidence that the observed activity was related to Delivery Optimization, based on service, registry and status context.
- **Remote IP/domain reputation:** Unknown / unverified.
- **Maliciousness:** Not established.
- **Recommended disposition:** Retain as an unverified contextual indicator; do not block solely on this evidence.

## Evidence gaps

1. No matching Sysmon Event ID 1 process-creation record for PID 2480 / the network event's process GUID was found in the queried archive.
2. The CIM process query returned blank executable path and command line fields.
3. No matching events were returned from the Application log for the Delivery Optimization provider during the queried window.
4. No authoritative IP/domain reputation result was collected.
5. The available evidence does not map the remote IP to a specific downloaded file or prove it served the Delivery Optimization job.

![CIM query for PID 2480 returns blank ExecutablePath and CommandLine](../screenshots/03-cim-blank-path-and-cmdline.png)
*CIM query for PID 2480 returns blank ExecutablePath and CommandLine*


![Delivery Optimization providers are registered to the Application log; the filtered query for 16:30–17:10 returned nothing](../screenshots/05-do-provider-and-application-log.png)
*Delivery Optimization providers are registered to the Application log; the filtered query for 16:30–17:10 returned nothing*


## Recommended next validation steps

If this indicator is revisited, collect independent evidence before taking action:

- Check the IP and hostname against reputable threat-intelligence sources and record the lookup time and source.
- Correlate DNS, proxy, firewall and network-device logs for the same time window.
- Identify the Delivery Optimization job/content using supported Windows diagnostics and correlate it with update/cache activity.
- Verify the binary signature and file metadata for the process image if there is a concrete reason to doubt the Windows service process.
- Preserve relevant Wazuh archive records and endpoint timestamps.

Do not convert an unverified IP or hostname into a confirmed malicious IOC merely because it appears in network telemetry.
