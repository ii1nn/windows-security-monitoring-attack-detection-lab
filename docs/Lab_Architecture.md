# Lab Architecture

```
                VirtualBox Host-Only network: 192.168.56.0/24

+--------------------------+   SMB (TCP 445) logons   +-----------------------------+
| Kali Linux (attacker)    |   Nmap TCP scan          | Windows 11 "SOC-Windows"    |
| 192.168.56.102           | -----------------------> | 192.168.56.20               |
| Nmap, smbclient, netcat  |                          | Security + Sysmon logs      |
+--------------------------+                          | Splunk Universal Forwarder  |
                                                      +--------------+--------------+
                                                                     |
                                                                     | forwarded events
                                                                     | TCP 9997
                                                                     v
                                                      +-----------------------------+
                                                      | Ubuntu Server "SOC_Splunk"  |
                                                      | 192.168.56.10               |
                                                      | Splunk Enterprise 10.6.1.1  |
                                                      | index=main -> SPL -> alerts |
                                                      | Splunk Web on HTTP 8000     |
                                                      +-----------------------------+
```

## Virtual machines

| VM name (VirtualBox) | Role | OS / software | IP | Why this role |
|---|---|---|---|---|
| `kali-linux-2026…` | Attacker | Kali Linux | 192.168.56.102 | Ships with Nmap, smbclient and netcat, so the attack traffic comes from real tools that generate real Windows telemetry. |
| `SOC-Windows` | Monitored endpoint | Windows 11 Home, Splunk Universal Forwarder, Sysmon | 192.168.56.20 | Windows endpoints are among the most commonly monitored assets in a SOC, and the Security log is the primary source for authentication and firewall events. |
| `SOC_Splunk` | SIEM | Ubuntu Server 24.04.5, Splunk Enterprise 10.6.1.1 | 192.168.56.10 | Keeping the SIEM on its own server separates the monitoring platform from the monitored host, as in a real deployment. |

The VirtualBox Manager screenshot in the [project report](Project_Documentation.pdf) confirms that all three VMs ran at the same time. The `SOC_Splunk` VM had 4096 MB RAM, 2 processors and a 40 GB virtual disk.

## Network design

- **Type:** VirtualBox Host-Only network
- **Range:** 192.168.56.0/24
- **Why Host-Only:** the VMs can reach each other and the host, but nothing is bridged to the home LAN or routed to the internet. Scans and failed logons therefore never leave the lab.
- **How the machines communicate:**
  - Kali → Windows: attack traffic (SMB TCP 445, TCP scan across ports)
  - Windows → Ubuntu: Universal Forwarder → Splunk receiving port **TCP 9997**
  - Analyst browser → Ubuntu: Splunk Web **HTTP 8000** (`http://192.168.56.10:8000`)

## Data flow

1. Kali generates controlled activity against 192.168.56.20.
2. Windows records it in the Security event log (4625 for failed logons; 5157 for connections blocked by the Windows Filtering Platform once auditing is enabled).
3. The Universal Forwarder reads the `Security` and `Microsoft-Windows-Sysmon/Operational` channels and sends them to 192.168.56.10:9997.
4. Splunk indexes the events into `index=main` with `host="SOC-Windows"` and `sourcetype="WinEventLog:security"`.
5. SPL searches aggregate the events and apply thresholds. The searches are saved as scheduled alerts.

## Endpoint controls in scope

- **Windows Defender Firewall:** all three profiles enabled (Domain, Private, Public). Rules were added for specific remote addresses only. The firewall was never disabled.
- **Windows Filtering Platform auditing:** `Filtering Platform Connection` subcategory set to audit **failure**, so that blocked connections generate 5157.
