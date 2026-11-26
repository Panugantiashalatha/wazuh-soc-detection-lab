# Day 10 — Investigation Evidence

## 1. Kali reconnaissance

- Source machine: Kali Linux
- Source IP: 192.168.235.131
- Target machine: Windows 11 SOC Target
- Target IP: 192.168.235.130
- Tool: Nmap
- Command used:

sudo nmap -sT -Pn -p 135,139,445,3389,5985 192.168.235.130

- Result: All five TCP ports were reported as filtered.
- Interpretation: The scan traffic was blocked; this does not prove the ports were closed.

## 2. Windows Security Event 5152

- Event ID: 5152
- Channel: Security
- Meaning: Windows Filtering Platform blocked a packet.
- Source: 192.168.235.131
- Destination: 192.168.235.130
- Destination ports observed: 135, 139, 445, 3389, 5985
- Protocol: TCP (6)

## 3. Wazuh collection

- Agent: windows-Soc-Target
- Agent ID: 001
- Event was found in Wazuh archives.
- Wazuh rule: 60104
- Alert level: 5
- Rule description: Windows audit failure event.
- Note: Rule 60104 is a generic audit-failure rule, not a dedicated port-scan detection.

![WazuhSvc reported Running on the Windows target](../screenshots/05-wazuh-agent-service-running.png)
*`WazuhSvc` reported Running on the Windows target.*


## 4. Login investigation

Six Security Event 4624 records were examined between 16:40 and 17:00.

- All six showed Logon Type 5.
- Account: NT AUTHORITY\SYSTEM
- No remote interactive or network logon was identified in these six records.
- This does not prove that no other user activity occurred.

## 5. Process investigation

Sysmon Event ID 1 showed:

- auditpol.exe running at approximately 16:48:14.
- Parent process: wazuh-agent.exe.
- Command: auditpol.exe /get /subcategory:"System Integrity"
- This supports the interpretation that the Wazuh agent was checking audit policy.

No Nmap process was identified on the Windows target.

## 6. Network investigation

Sysmon Event ID 3 records examined in the selected time window did not show connections involving Kali IP 192.168.235.131.

This does not disprove the scan: blocked inbound packets were evidenced by Security Event 5152.

## 7. Investigation limitations

- The investigation examined selected time windows, not every event on the endpoint.
- Event 5152 proves packet blocking, not successful exploitation.
- No compromise was demonstrated by the evidence examined.

- Wazuh archive buffer warnings mean some historical event loss may have occurred.
- Event timestamps and timezone should be verified before external reporting.

## 8. Evidence conclusion

The evidence supports that Kali Linux performed TCP reconnaissance against the Windows 11 target on ports 135, 139, 445, 3389 and 5985. Windows blocked the observed packets and generated Security Event 5152. Wazuh collected the event and generated generic rule 60104.

No successful exploitation or compromise was demonstrated by the examined evidence.
