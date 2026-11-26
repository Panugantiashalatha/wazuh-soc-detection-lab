# Day 10 — SOC Investigation Findings

## 1. Incident Summary

A TCP reconnaissance scan was conducted from the Kali Linux machine (192.168.235.131) against the Windows 11 SOC target (192.168.235.130).

The scan targeted ports 135, 139, 445, 3389 and 5985.

## 2. Key Findings

### Finding 1 — Reconnaissance detected

Windows Security Event ID 5152 recorded packets from Kali being blocked by Windows Filtering Platform.

### Finding 2 — Wazuh collection confirmed

Wazuh agent windows-Soc-Target collected the Security events. Wazuh rule 60104 generated a Level 5 Windows audit failure alert.

This is a generic audit-failure alert, not a dedicated port-scan detection.

![WazuhSvc reported Running on the Windows target](../screenshots/05-wazuh-agent-service-running.png)
*`WazuhSvc` reported Running on the Windows target.*


### Finding 3 — Login investigation

The six examined Event ID 4624 records showed Logon Type 5 under NT AUTHORITY\SYSTEM.

No remote interactive or network logon was identified in those records.

### Finding 4 — Process investigation

Sysmon Event ID 1 identified auditpol.exe launched by wazuh-agent.exe.

This supports the conclusion that the process was associated with Wazuh agent audit-policy checks, rather than evidence of Nmap running on the target.

### Finding 5 — Network investigation

The examined Sysmon Event ID 3 records did not show a connection involving Kali's IP address.

Security Event ID 5152 independently provides evidence of blocked inbound packets.

## 3. Impact Assessment

The examined evidence confirms blocked reconnaissance traffic.

No successful exploitation, unauthorised access or endpoint compromise was demonstrated.

## 4. Investigation Limitations

- Only selected event time windows were examined.
- Sysmon network records did not show the Kali scan.
- Event 5152 confirms packet blocking, not an attempted successful compromise.
- Wazuh archive buffer warnings mean some historical event loss may have occurred.
- The timezone should be verified before producing an external incident report.

## 5. Recommended Improvements

1. Develop a dedicated Wazuh detection for repeated inbound blocked connection attempts.
2. Monitor Security Event IDs 5152 and 5157.
3. Review Wazuh archive buffer capacity and event ingestion.
4. Improve correlation between firewall events and Sysmon telemetry.
5. Preserve timestamps and supporting evidence for future investigations.

## 6. Final Conclusion

The investigation successfully traced Kali TCP reconnaissance to Windows Filtering Platform blocked-packet events and Wazuh collection.

The evidence demonstrates a working endpoint telemetry and SIEM investigation workflow. It does not demonstrate successful exploitation or compromise.
