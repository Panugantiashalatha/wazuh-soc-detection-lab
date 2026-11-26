# Troubleshooting log

Real problems met on Day 9, what the evidence showed, and what fixed them.

| # | Problem | Cause | Fix |
|---|---|---|---|
| A | Nmap reported all five ports `filtered` | Windows Firewall dropping inbound packets | Enabled packet-drop auditing and confirmed Event 5152. The firewall was **not** disabled |
| B | Event 5152 never reached Wazuh | Agent's Security query excluded it (`EventID != 5152`) | Removed that one exclusion, kept the others, restarted the agent |
| C | Agent restart left `WazuhSvc` stopped | Service did not stop cleanly | `Start-Service -Name WazuhSvc`, then `Get-Service` to confirm Running |
| D | `wazuh-indexer` failed to start in time | systemd start timeout too short for this VM | Override with `TimeoutStartSec=300` |
| E | `wazuh-manager` start timeout; API unavailable | Same | Same override |
| F | `jq: parse error` on `archives.json` | One malformed JSON line | `jq -R 'fromjson?\| ...'` skips bad lines |
| G | PowerShell command failed in Kali terminal | Ran a Windows command on the wrong machine | Run `Get-WinEvent` in Windows PowerShell |

## Details

### B. The collection gap (most important)

The event existed on the host, so the host-side check passed, and the agent was running, so the service check passed. Only comparing the host log with the manager archive showed the gap. Lesson: verify each hop of the pipeline separately.

### D and E. systemd overrides

```bash
sudo systemctl edit wazuh-indexer      # and wazuh-manager
```
```ini
[Service]
TimeoutStartSec=300
```
```bash
systemctl show wazuh-indexer -p TimeoutStartUSec
systemctl show wazuh-manager -p TimeoutStartUSec
```

This gives the services longer to start. It does not explain *why* they were slow (likely VM resources); I have not investigated that, so I do not claim a root-cause fix.

### F. Malformed archive line

```bash
sudo jq -R 'fromjson? | select(...)' /var/ossec/logs/archives/archives.json
```

`-R` reads raw lines and `fromjson?` silently drops lines that do not parse. The cost is that skipped lines are invisible, so a missing event could be hiding in one.

### G. Wrong shell

![PowerShell typed into Kali](../screenshots/05-wrong-shell-powershell-on-kali.png)

`Get-WinEvent` is a Windows cmdlet. In Kali's zsh it fails with a parse error, and a mistyped `MessagesSsSsS` is visible in the second attempt. I now label every command block with the VM it belongs to.

### Manager health check

![Dashboard service](../screenshots/06-manager-dashboard-service-active.png)

```bash
sudo systemctl status wazuh-dashboard --no-pager
```
