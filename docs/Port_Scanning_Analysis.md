# Scenario 2: Port Scanning Detection (Event ID 5157)

*The screenshot evidence for this scenario is included in the [project report](Project_Documentation.pdf).*

## Process

1. Verified Kali → Windows connectivity.
2. Ran Nmap against the Windows lab endpoint only.
3. Reviewed open and filtered ports.
4. Enabled Windows Filtering Platform failure auditing.
5. Generated blocked-connection events.
6. Forwarded the events to Splunk.
7. Investigated Event ID 5157.
8. Extracted the source IP, destination IP, and destination port.
9. Built the SPL detection.
10. Saved it as a scheduled alert.
11. Reviewed the scheduler execution records.

## 1. Firewall baseline

```powershell
Get-NetFirewallProfile | Select Name, Enabled
# Domain True / Private True / Public True
```

All profiles stayed enabled throughout. Lab traffic was controlled with rules scoped to Kali's address. Before the scan, I tested a block rule:

1. Created the inbound rule **SOC Lab - Block SMB from Kali**, which blocks TCP 445 from 192.168.56.102 only.
2. Tested from Kali with `nc -vz -w 3 192.168.56.20 445`. The connection **timed out**, which confirmed that SMB was blocked.
3. **Removed** the blocking rule to restore SMB connectivity for the rest of the lab.
4. With connectivity restored, ran the Nmap scanning tests.

## 2. Scan (Kali)

```bash
nmap -sT -sV 192.168.56.20
```

- `-sT`: TCP connect scan. Completes the full three-way handshake, so the attempts are real connections that the endpoint's firewall evaluates.
- `-sV`: service/version detection on open ports.
- No `-p` option, so Nmap scans its default top 1,000 TCP ports.

**Result:**

```
Host is up (0.0050s latency).
Not shown: 999 filtered tcp ports (no-response)
PORT    STATE SERVICE       VERSION
445/tcp open  microsoft-ds?
MAC Address: …  (Oracle VirtualBox virtual NIC)
Nmap done: 1 IP address (1 host up) scanned in 14.78 seconds
```

## 3. Making the scan visible: WFP auditing

```powershell
auditpol /get /subcategory:"Filtering Platform Connection"          # No Auditing
auditpol /set /subcategory:"Filtering Platform Connection" /failure:enable
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=5157} -MaxEvents 10
# 5157  The Windows Filtering Platform has blocked a connection....
```

The Nmap run is stamped 16:55 −0500 on Kali (00:55 on 15 Dec in Riyadh time). The first 5157 events on Windows are stamped 12:54:51–52 AM on 15 Dec, so they appear within about a minute of the scan.

## 4. Investigation in Splunk

```spl
index=main host="SOC-Windows" EventCode=5157
| stats count by Destination_Address
```
→ all 5157 events in the last 24 hours have `Destination_Address = 192.168.56.20` (4 events).

```spl
index=main host="SOC-Windows" EventCode=5157
| table _time Source_Address Destination_Address Destination_Port
| sort -_time
```

| _time | Source_Address | Destination_Address | Destination_Port |
|---|---|---|---|
| 2026-12-15 02:27:06.085 | 192.168.56.102 | 192.168.56.20 | 139 |
| 2026-12-15 02:27:06.085 | 192.168.56.102 | 192.168.56.20 | 135 |
| 2026-12-15 02:27:05.022 | 192.168.56.102 | 192.168.56.20 | 135 |
| 2026-12-15 02:27:05.022 | 192.168.56.102 | 192.168.56.20 | 139 |

**Interpretation:** one external source (Kali) tried to connect to two different service ports on the endpoint within about one second, and the firewall blocked both. Each port appears twice, which is consistent with a TCP SYN retransmission after the first attempt got no reply.

| Port | Service | Why an attacker probes it |
|---|---|---|
| TCP 135 | Microsoft RPC Endpoint Mapper | Enumerates RPC services. Used by WMI and DCOM, and for remote management and lateral movement |
| TCP 139 | NetBIOS Session Service | Legacy SMB transport. Reveals NetBIOS names and shares |
| TCP 445 | SMB over TCP (microsoft-ds) | File sharing, remote administration, a common lateral-movement and exploitation target |

## 5. Why Nmap and Windows disagree

- **Open** (445): the handshake completed, so a service is listening and reachable.
- **Filtered** (999 ports): no response. The firewall dropped the probe silently.
- **Blocked connection (5157):** Windows' own record of a refused connection.

Nmap reported 999 filtered ports, but Windows logged 5157 only for a few of them. A likely reason is that connection auditing (5157) applies to ports where something is bound, such as 135 and 139, while drops to ports with no listener belong to the separate *Filtering Platform Packet Drop* subcategory (Event ID 5152), which was not enabled. *I did not test this explanation.* Either way, the detection is built on the events Windows actually produced.

## 6. Detection

[`detections/Port_Scanning.spl`](../detections/Port_Scanning.spl)

```spl
index=main host="SOC-Windows" EventCode=5157
| bin _time span=1m
| stats dc(Destination_Port) as Unique_Ports by _time Source_Address
| where Unique_Ports >= 2
```

Applied to the events above, it returns one row: `_time=02:27`, `Source_Address=192.168.56.102`, `Unique_Ports=2`. This is consistent with the scheduler's `result_count=1`.

**Threshold:** `>= 2` distinct ports per minute is a **simplified lab threshold**. On a real network, a host can easily hit two blocked ports in a minute through normal discovery traffic. A production rule would use a higher distinct-port count (often 10–20+), allow-list authorized scanners and management systems, and consider adding `dc(Destination_Address)` to catch horizontal sweeps across many hosts.

## 7. Alert: SOC - Port Scanning Detection

| Setting | Value |
|---|---|
| Description | Detect multiple blocked connections to different destination ports from the same source IP within one minute |
| Type | Scheduled, cron `* * * * *` |
| Time range | Last 15 minutes |
| Trigger | Number of Results > 0, Once |
| Action | Add to Triggered Alerts, Severity Medium |

**Validation status:** the detection search returns a matching result, and the scheduler records showed successful executions with `result_count=1`. **A Fired Alert was not conclusively verified.** The alert page captured right after saving (modified 02:24:49) shows "There are no fired events for this alert". The matching 5157 events (02:27) arrived after that capture.

MITRE ATT&CK: T1046 – Network Service Discovery.
