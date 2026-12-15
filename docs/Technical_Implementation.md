# Technical Implementation

This document walks through how I built the lab, in the order I built it. Each step lists the commands or settings I used and the evidence behind it. The screenshots referred to below are included in the [project report](Project_Documentation.pdf). Where a step was done but no screenshot was captured, the evidence line says so.

---

## 1. Lab environment (Oracle VirtualBox)

1. Created three VMs: `SOC-Windows` (Windows 11 Home), `SOC_Splunk` (Ubuntu Server 24.04.5), and Kali Linux.
2. Attached all three to the same **Host-Only** adapter on 192.168.56.0/24.
3. Assigned addresses: Kali 192.168.56.102, Windows 192.168.56.20, Ubuntu 192.168.56.10.
4. Verified that the machines could reach each other before installing anything (see [Troubleshooting – Issue 1](Troubleshooting_and_Resolutions.md#issue-1-kali-to-windows-network-connectivity)).

**Evidence:** VirtualBox Manager screenshot (all three VMs running).

---

## 2. Splunk Enterprise on Ubuntu Server

| Item | Value |
|---|---|
| Version | Splunk Enterprise 10.6.1.1 |
| Install directory | `/opt/splunk` |
| Splunk Web | `http://192.168.56.10:8000` |
| Receiving port | TCP 9997 |
| Index used | `main` |

*Commands confirmed by the project owner (not captured in a screenshot):*

```bash
sudo /opt/splunk/bin/splunk start --run-as-root
```
Starts the splunkd service and Splunk Web. `--run-as-root` lets Splunk run under the root account. That is acceptable in an isolated lab. A production deployment would run Splunk as a dedicated non-root `splunk` user.

```bash
sudo /opt/splunk/bin/splunk status
```
Confirms that `splunkd` is running (and shows its PID) before testing anything that depends on it.

**Receiving:** Splunk was configured to listen for forwarded data on **TCP 9997**, the conventional Splunk-to-Splunk receiving port.

**Evidence:** the Splunk Web home screenshot shows Splunk Enterprise reachable at 192.168.56.10:8000. The Search page title in other screenshots shows "Splunk 10.6.1.1". *No screenshots were captured of the `start`/`status` commands or of the receiving-port configuration.*

---

## 3. Splunk Universal Forwarder on Windows

| Item | Value |
|---|---|
| Install directory | Not recorded in the project evidence |
| Windows service | `SplunkForwarder` (status checked with `Get-Service`) |
| Forwarding destination | `192.168.56.10:9997` (per the project owner's notes) |

**inputs.conf** (stanzas as recorded in the project owner's notes)

```ini
[WinEventLog://Security]
disabled = 0
index = main
renderXml = false

[WinEventLog://Microsoft-Windows-Sysmon/Operational]
disabled = 0
index = main
renderXml = false
```

- `[WinEventLog://Security]`: collects the Windows Security log. This channel holds authentication events (4624/4625), privilege use, and, with auditing enabled, Windows Filtering Platform events (5156/5157).
- `[WinEventLog://Microsoft-Windows-Sysmon/Operational]`: collects Sysmon telemetry (process creation, network connections, and so on). Sysmon provides process-level detail that the Security log lacks.
- `disabled = 0`: the input is enabled.
- `index = main`: the index the events are written to. All detections search `index=main`.
- `renderXml = false`: events arrive in classic text format, and Splunk extracts fields such as `Source_Network_Address` and `Destination_Port` from it.

**outputs.conf** forwards data to the Splunk indexer at `192.168.56.10:9997` (per the project owner's notes; the file's exact contents were not captured).

**Connectivity test**

```powershell
Test-NetConnection 192.168.56.10 -Port 9997
```
`TcpTestSucceeded : True` means a full TCP handshake to the Splunk receiver succeeded. This rules out the network path, the Ubuntu-side firewall, and the receiver itself as causes of missing data. If the result is `False`, the forwarder cannot deliver anything regardless of its configuration.

**Service check**

```powershell
Get-Service SplunkForwarder
```
Used to confirm that the forwarder service was running (confirmed by the project owner; not captured in a screenshot). If the service is stopped, no events are read or forwarded.

**Evidence:** `sourcetype="WinEventLog:security"` events from `host="SOC-Windows"` are indexed (see the 4625 account / logon type and the 5157 indexed-in-Splunk screenshots). This proves the Security-log input and forwarding work. *No screenshots were captured of `inputs.conf`/`outputs.conf`, `Test-NetConnection`, the service status, or Sysmon events in Splunk.*

---

## 4. Windows audit policy for firewall telemetry

```powershell
auditpol /get /subcategory:"Filtering Platform Connection"   # → No Auditing
auditpol /set /subcategory:"Filtering Platform Connection" /failure:enable
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=5157} -MaxEvents 10
```

Enabling **failure** auditing on this subcategory makes Windows write Event ID **5157** whenever the Windows Filtering Platform blocks a connection. Only failure auditing was enabled. Success auditing (5156, allowed connections) would also log every permitted connection and is very noisy.

**Evidence:** auditpol and Event 5157 screenshot.

---

## 5. Windows Firewall changes

```powershell
Get-NetFirewallProfile | Select Name, Enabled
New-NetFirewallRule -DisplayName "SOC Lab - Block SMB from Kali" -Direction Inbound `
  -Protocol TCP -LocalPort 445 -RemoteAddress 192.168.56.102 -Action Block -Profile Any
```

- All three firewall profiles were confirmed **Enabled**.
- The rule is scoped to one protocol, one port, and one remote address. It affects only Kali's SMB traffic.
- From Kali, `nc -vz -w 3 192.168.56.20 445` then returned **Connection timed out**, confirming the rule was enforced.
- I then removed the block rule to restore SMB connectivity, and ran the Nmap scanning tests after connectivity was restored.
- An inbound ICMPv4 rule restricted to 192.168.56.102 was also created for ping testing. *No screenshot.*

**Evidence:** screenshots of the enabled firewall profiles, the SMB block rule, and the `nc` timeout from Kali.

---

## 6. Attack simulation

| Scenario | Command (from Kali) | Detail |
|---|---|---|
| SMB brute force | `smbclient -L //192.168.56.20 -U 'SOC-WINDOWS\vboxuser'` (repeated, wrong password) | [Brute_Force_Analysis.md](Brute_Force_Analysis.md) |
| Port scan | `nmap -sT -sV 192.168.56.20` | [Port_Scanning_Analysis.md](Port_Scanning_Analysis.md) |

---

## 7. SPL search and detection engineering

I built both detections step by step, starting with raw events and adding one command at a time until the output answered the detection question.

### Building blocks

| Technique | Example | Purpose |
|---|---|---|
| Filter by index | `index=main` | Search only where the forwarder writes |
| Filter by host | `host="SOC-Windows"` | Limit to the monitored endpoint |
| Filter by source type | `sourcetype="WinEventLog:security"` | Limit to the Security log |
| Filter by Event ID | `EventCode=4625` / `EventCode=5157` | Pick the behavior being investigated |
| Inspect fields | `\| table _time Account_Name Logon_Type …` | See which fields exist and what they contain |
| Time-bucket | `\| bin _time span=5m` | Put events into fixed windows so they can be counted per window |
| Aggregate | `\| stats count … by _time Source_Network_Address` | Count events per window and per source |
| Distinct count | `\| stats dc(Destination_Port) …` | Count *different* ports, which is the signature of a scan |
| Threshold | `\| where Failed_Attempts >= 2` | Keep only windows that cross the detection threshold |
| Schedule | Save As → Alert | Run the search automatically and trigger on results |

### Detection 1: SMB brute force

Investigation searches used along the way:

```spl
index=main host="SOC-Windows" sourcetype="WinEventLog:security" EventCode=4625
| table _time Account_Name Logon_Type
```
```spl
index=main host="SOC-Windows" sourcetype="WinEventLog:security" EventCode=4625
| table _time Account_Name TargetUserName IpAddress Workstation_Name Logon_Type Failure_Reason
```
The `IpAddress` and `TargetUserName` columns came back empty, because those are XML field names. With `renderXml = false`, Splunk extracts the source IP as `Source_Network_Address`. The aggregation and the final rule therefore use `Source_Network_Address`.

Final detection:

```spl
index=main EventCode=4625
| search Source_Network_Address="192.168.56.102"
| bin _time span=5m
| stats count as Failed_Attempts by _time Source_Network_Address
| where Failed_Attempts >= 2
```

| Line | What it does |
|---|---|
| `index=main EventCode=4625` | All failed-logon events |
| `search Source_Network_Address="192.168.56.102"` | Keep events from the lab attacker |
| `bin _time span=5m` | Round each event time down to its 5-minute window |
| `stats count as Failed_Attempts by _time Source_Network_Address` | One row per window per source, with the number of failures |
| `where Failed_Attempts >= 2` | Return only windows with 2 or more failures |

**Result meaning:** each row is a 5-minute window in which Kali failed to authenticate at least twice. Before the `where` clause was added, the aggregation returned windows with counts of 2, 2, 1 and 2 (failed-attempts-per-5-minutes screenshot). The `where` clause removes the single-failure window.

### Detection 2: Port scanning

Investigation searches:

```spl
index=main host="SOC-Windows" EventCode=5157
| stats count by Destination_Address
```
```spl
index=main host="SOC-Windows" EventCode=5157
| table _time Source_Address Destination_Address Destination_Port
| sort -_time
```

Final detection:

```spl
index=main host="SOC-Windows" EventCode=5157
| bin _time span=1m
| stats dc(Destination_Port) as Unique_Ports by _time Source_Address
| where Unique_Ports >= 2
```

| Line | What it does |
|---|---|
| `index=main host="SOC-Windows" EventCode=5157` | Connections blocked by WFP on the endpoint |
| `bin _time span=1m` | One-minute windows. Scans are fast, so a short window works |
| `stats dc(Destination_Port) as Unique_Ports by _time Source_Address` | Number of **different** destination ports each source hit per minute |
| `where Unique_Ports >= 2` | Flag sources that touched 2 or more ports in a minute |

**Result meaning:** in the captured data, 192.168.56.102 was blocked on ports 135 and 139 within the same minute (02:27). That gives `Unique_Ports = 2`, so the window matches. This is consistent with the scheduler's `result_count=1`.

### Why the order matters

- `bin` must come **before** `stats`. Otherwise `_time` keeps its raw value and every event becomes its own group.
- `stats` replaces the event list with a summary table. After it, only the `by` fields and the computed fields exist. A second `stats` or a `table` placed earlier drops the fields a later command needs.
- `where` must come **after** `stats`, because `Failed_Attempts` and `Unique_Ports` do not exist until `stats` creates them.

### Saving as alerts

See [README §10](../README.md#10-alert-configuration) and the alert screenshots in the [project report](Project_Documentation.pdf).
