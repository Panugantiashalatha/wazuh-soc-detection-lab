# Day 11 — Threat Hunting Findings

## Executive summary

The Day 11 hunt identified repeated outbound HTTP network telemetry to `185.21.255.245` associated with `svchost.exe` PID 2480 on the Windows SOC target. Local service, registry and Delivery Optimization status evidence strongly associates the process with Windows Delivery Optimization (`DoSvc`) performing background caching.

The remote IP `185.21.255.245` and hostname `no-ptr.cilix.cloud` remain unverified. The investigation did not establish that they are malicious or that the IP supplied the cached content. No evidence in the reviewed material proves endpoint compromise.

## Key findings

### Finding 1 — PID 2480 was associated with Delivery Optimization

A service query on the Windows endpoint returned PID 2480 as the running `DoSvc` service, displayed as `Delivery Optimization`, running under `NT AUTHORITY\NETWORK SERVICE`.

![Service lookup: PID 2480 = `DoSvc` (Delivery Optimization), Running, NT Authority\NetworkService](../screenshots/02-pid2480-maps-to-dosvc.png)
*Service lookup: PID 2480 = `DoSvc` (Delivery Optimization), Running, NT Authority\NetworkService*


**Assessment:** Strong local process/service attribution.

### Finding 2 — Repeated outbound network records were observed

Sysmon Event ID 3 contained 25 records for `svchost.exe` PID 2480 connecting from `192.168.235.130` to `185.21.255.245` on TCP port 80. The destination hostname was recorded as `no-ptr.cilix.cloud`.

The records span approximately `2026-11-14 16:36:09 UTC` to `17:00:50 UTC`.

**Assessment:** The network activity is observed. The records do not, by themselves, establish maliciousness or 25 distinct sessions.

### Finding 3 — Delivery Optimization context supports a background caching explanation

Sysmon registry activity associated with the process referenced Delivery Optimization swarm/job and cache-related paths. The Windows Delivery Optimization status query reported a background caching job with status `Caching`, priority `Background`, and 208,393,552 bytes downloaded. The output reported zero bytes from peers and zero bytes from Internet peers, and 208,393,552 bytes from a cache server over HTTP.

**Assessment:** Consistent with Delivery Optimization managing background caching. This does not prove the destination IP supplied the content.

![`Get-DeliveryOptimizationStatus`: background caching job, all bytes over HTTP from a cache server, none from peers](../screenshots/04-delivery-optimization-status.png)
*`Get-DeliveryOptimizationStatus`: background caching job, all bytes over HTTP from a cache server, none from peers*


### Finding 4 — Operator-launched sudo.exe was explained by lab activity

Sysmon Event ID 1 recorded `sudo.exe` launched by `soc-Target\Asha` from PowerShell with an attempted Linux command. This aligns with the operator's command attempt in the Windows VM and the subsequent message that sudo was disabled.

![Wazuh agent service running; `sudo` attempts in PowerShell return "Sudo is disabled on this machine"](../screenshots/01-wazuh-agent-and-sudo-attempt.png)
*Wazuh agent service running; `sudo` attempts in PowerShell return "Sudo is disabled on this machine"*


**Assessment:** Explained by known lab activity; not treated as a malicious IOC.

## Unresolved questions and limitations

- The matching process-creation event for PID 2480 / its process GUID was not found in the queried archive.
- The CIM process query returned blank executable path and command line fields.
- The Delivery Optimization provider's Application log query returned no events for the examined time window.
- The remote IP and hostname were not validated against an authoritative threat-intelligence source.
- The available evidence does not prove which remote system supplied the cached content.
- Previous archive buffer warnings mean complete historical event capture cannot be assumed.

![CIM query for PID 2480 returns blank ExecutablePath and CommandLine](../screenshots/03-cim-blank-path-and-cmdline.png)
*CIM query for PID 2480 returns blank ExecutablePath and CommandLine*


![Delivery Optimization providers are registered to the Application log; the filtered query for 16:30–17:10 returned nothing](../screenshots/05-do-provider-and-application-log.png)
*Delivery Optimization providers are registered to the Application log; the filtered query for 16:30–17:10 returned nothing*


## Risk assessment

**Disposition:** Unverified contextual network indicator; no confirmed malicious IOC.

**Action:** Do not block `185.21.255.245` or disable Delivery Optimization based only on these findings. Preserve the records and seek independent corroboration if the activity recurs or additional suspicious evidence appears.

## Conclusion

The investigation used process, network, registry, service and Delivery Optimization status evidence to build context around an unusual-looking outbound destination. The strongest supported explanation is background Delivery Optimization activity. The remote destination remains unverified, and the evidence collected does not establish compromise. Conclusions are limited to the data and time windows reviewed.

## Day 11 completion checklist

- [x] Review Sysmon process, network, file and registry telemetry (Event IDs 1, 3, 11, 12 and 13).
- [x] Investigate the outbound destination and process context.
- [x] Correlate process PID with the Windows service.
- [x] Review Delivery Optimization registry and status context.
- [x] Record IOC confidence, evidence gaps and analyst disposition.
- [ ] Add screenshots or exported raw event evidence to an `evidence/` folder if not already preserved.
