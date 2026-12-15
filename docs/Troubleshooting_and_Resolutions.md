# Technical Challenges, Troubleshooting & Resolutions

Each issue follows the same structure: problem, symptoms, investigation, root cause (only where confirmed), resolution, verification, and the lesson learned. The screenshots referred to in the evidence lines are included in the [project report](Project_Documentation.pdf).

---

## Issue 1: Kali-to-Windows network connectivity

- **Problem:** before any attack simulation, I had to confirm that Kali could reach the Windows endpoint on the Host-Only network.
- **Symptoms:** ICMP connectivity between Kali and Windows was affected by Windows Firewall.
- **Investigation:** checked that both VMs were on the same Host-Only adapter, confirmed the IP addresses (Kali 192.168.56.102, Windows 192.168.56.20), and ran ping tests. Windows Firewall blocks inbound ICMPv4 echo requests by default.
- **Root cause:** Windows Firewall was blocking inbound ICMPv4 from Kali. A scoped ICMP rule resolved it.
- **Resolution:** kept the Host-Only network configuration and added a narrow inbound **ICMPv4** allow rule restricted to remote address 192.168.56.102.
- **Verification:** ping from Kali to Windows succeeded.
- **Lesson:** ICMP is the quickest layer-3 check. A successful ping rules out addressing and virtual-network problems, so later failures can be narrowed to a service or a firewall rule.
- **Evidence:** *not captured in screenshots.*

---

## Issue 2: Windows Firewall and controlled SMB access

- **Problem:** I needed SMB (TCP 445) traffic from Kali to behave predictably and to generate firewall telemetry, without turning the firewall off.
- **Symptoms / investigation:**
  - `Get-NetFirewallProfile` showed all three profiles (Domain, Private, Public) **Enabled**.
  - Created a rule scoped to Kali only:
    ```powershell
    New-NetFirewallRule -DisplayName "SOC Lab - Block SMB from Kali" -Direction Inbound `
      -Protocol TCP -LocalPort 445 -RemoteAddress 192.168.56.102 -Action Block -Profile Any
    ```
  - From Kali, `nc -vz -w 3 192.168.56.20 445` → **Connection timed out**. The rule was enforced.
- **Sequence:**
  1. Created the inbound rule **SOC Lab - Block SMB from Kali**, which blocks TCP 445 from 192.168.56.102 only.
  2. Tested from Kali with `nc -vz -w 3 192.168.56.20 445`. The connection **timed out**, which confirmed that SMB was blocked.
  3. **Removed** the blocking rule to restore SMB connectivity for the rest of the lab.
  4. With connectivity restored, ran the Nmap scanning tests.
- **Resolution:** kept every firewall profile enabled and controlled lab traffic with rules scoped to Kali's IP address and specific ports. After the block test, removed the SMB block rule so that SMB connectivity was restored for the following tests. Enabled WFP failure auditing (Issues 3–4) so that blocked attempts become log events.
- **Verification:** the block was confirmed by the `nc` timeout. After the rule was removed, the Nmap scan reported 445/tcp open. Blocked traffic on other ports later produced Event ID 5157 (Issue 4).
- **Lesson:** a rule that names one remote address and one port changes exactly what the test needs and nothing else. Disabling the firewall would remove the very control whose telemetry the lab is meant to study.
- **Evidence:** screenshots of the enabled firewall profiles, the SMB block rule, and the `nc` timeout from Kali.

---

## Issue 3: Incorrect command (`audit` instead of `auditpol`)

- **Problem:** the command to enable WFP auditing failed.
- **Symptoms:** `audit /set /subcategory:"Filtering Platform Connection" /failure:enable` →
  *"The term 'audit' is not recognized as the name of a cmdlet, function, script file, or operable program."* (`CommandNotFoundException`)
- **Investigation:** the error means PowerShell could not find any cmdlet, function, alias or executable called `audit`. The policy tool is `auditpol.exe`.
- **Root cause:** typo in the executable name.
- **Resolution:**
  ```powershell
  auditpol /set /subcategory:"Filtering Platform Connection" /failure:enable
  ```
  → *"The command was successfully executed."*
- **Verification:** `auditpol /get /subcategory:"Filtering Platform Connection"`, followed by a check of the Security log for 5157 (Issue 4).
- **Lesson:** `auditpol` is a native Windows executable (`C:\Windows\System32\auditpol.exe`), not a PowerShell cmdlet. PowerShell runs it like any other program, with `/switch` arguments instead of `-Parameter` syntax, and it changes the local security audit policy directly. Reading the error message carefully (command not found, rather than access denied) pointed straight to the fix.
- **Evidence:** auditpol and Event 5157 screenshot.

---

## Issue 4: Event ID 5157 initially missing

- **Problem:** a search for Event ID 5157 returned nothing.
- **Investigation:** checked the audit policy with `auditpol /get /subcategory:"Filtering Platform Connection"` → **No Auditing**.
- **Root cause (confirmed):** Windows does not log WFP connection events by default. With no auditing on this subcategory, a blocked connection leaves no Security-log record.
- **Resolution:** enabled failure auditing (Issue 3).
- **Verification:** `Get-WinEvent -FilterHashtable @{LogName='Security'; Id=5157} -MaxEvents 10` returned 5157 events: *"The Windows Filtering Platform has blocked a connection."*
- **Lesson:** Event ID 5157 means that WFP blocked an inbound or outbound connection, and it records the application, source and destination addresses, ports, and protocol. If a detection relies on an event, the first check is whether the audit policy produces that event at all.
- **Evidence:** auditpol and Event 5157 screenshot.

---

## Issue 5: Confirming event forwarding to Splunk

- **Problem:** I needed proof that the Windows events were reaching and being indexed by Splunk, and were not only present in the local Event Viewer.
- **Investigation (hop by hop):**
  1. Forwarder service: `Get-Service SplunkForwarder` showed the service running.
  2. Network path: `Test-NetConnection 192.168.56.10 -Port 9997` → `TcpTestSucceeded : True`.
  3. Configuration: `inputs.conf` (Security + Sysmon/Operational → `index=main`) and `outputs.conf` (→ 192.168.56.10:9997).
  4. Indexed data: searched Splunk for the endpoint's events.
- **Resolution / verification:**
  ```spl
  index=main host="SOC-Windows" EventCode=5157
  ```
  returned the 5157 events in Splunk (4 events in the last 24 hours, all with `Destination_Address = 192.168.56.20`). 4625 events from the same host were also indexed under `sourcetype="WinEventLog:security"`.
- **Lesson:** a result in Splunk for `host="SOC-Windows"` with a Security-log Event ID proves the whole chain: audit policy → event log → forwarder input → network → receiver → index. Every hop has to work for that search to return anything.
- **Evidence:** 5157-indexed-in-Splunk screenshot. *Service status, Test-NetConnection, and configuration files were not captured in screenshots.*

---

## Issue 6: Nmap results vs. Windows firewall events

- **Problem:** Nmap showed one open port and 999 filtered ports, but Windows wrote only a few 5157 events.
- **Investigation:**
  - Nmap (`nmap -sT -sV 192.168.56.20`): **445/tcp open microsoft-ds**, **999 filtered**.
  - Splunk 5157 events: `Source_Address 192.168.56.102 → Destination_Address 192.168.56.20` on **TCP 135** and **TCP 139**.
- **Explanation of the terms:**
  - **Open:** the TCP handshake completed, so a service is listening (SMB on 445).
  - **Filtered:** Nmap got no response, so something (here, Windows Firewall) dropped the probe.
  - **Blocked connection (5157):** WFP's record that it refused a connection.
  - **TCP 135:** Microsoft RPC Endpoint Mapper. **TCP 139:** NetBIOS Session Service (legacy SMB). **TCP 445:** SMB over TCP (microsoft-ds).
- **Why the two views differ:** Nmap infers a port's state from the responses it gets. Windows logs only what its audit policy covers. A likely explanation is that WFP *connection* auditing (5157) records blocked attempts to ports where a service is bound, such as 135 and 139, while probes to ports with no listener are dropped at the packet level. Those drops would be logged as Event ID 5152 under the separate *Filtering Platform Packet Drop* subcategory, which was not enabled. *I did not test this explanation in the lab.*
- **Resolution:** built the detection on the events Windows actually generated (5157 with `Destination_Port`), and did not assume that every Nmap probe would produce a log entry.
- **Lesson:** attacker tooling and defender telemetry rarely match one to one. A detection must be written against the data the SIEM actually holds.
- **Evidence:** Nmap scan screenshot and the 5157 source / destination / port screenshot.

---

## Issue 7: SPL syntax and field aggregation

- **Problem:** several draft searches failed or returned unexpected results.
- **Errors and fixes:**

| Mistake | Symptom | Fix |
|---|---|---|
| Wrong `span` argument in `bin` | Search returned a syntax error | Use `bin _time span=1m` / `span=5m` (number + unit, no spaces) |
| `ds()` instead of `dc()` | Search returned a syntax error | `dc()` is Splunk's distinct-count function |
| Two `stats` commands in a row | Fields needed later (e.g. `Destination_Port`) were gone | Compute everything in one `stats`. After `stats`, only `by` fields and computed fields remain |
| `table` before aggregation | Later aggregation did not produce the expected results | `table` is for display. Put it last, or not at all, in a detection |
| `IpAddress` used for source IP | Empty column | Use the field Splunk extracts from classic-format events: `Source_Network_Address` |

- **Final query:**
  ```spl
  index=main host="SOC-Windows" EventCode=5157
  | bin _time span=1m
  | stats dc(Destination_Port) as Unique_Ports by _time Source_Address
  | where Unique_Ports >= 2
  ```
- **Lesson:** SPL is a pipeline. Each command only sees what the previous command passed on. Building a search incrementally, and checking the output at each pipe, is the fastest way to find the broken step.
- **Evidence:** the empty `IpAddress` column is visible in the 4625 workstation / failure reason screenshot. *The other error messages were not captured.*

---

## Issue 8: Alert configuration and scheduling

- **Configuration:** *SOC - Port Scanning Detection*

| Setting | Value | Purpose |
|---|---|---|
| Alert type | Scheduled (cron) | Runs the search automatically on a schedule |
| Cron | `* * * * *` | Every minute, giving short detection latency for a fast event like a scan |
| Time range | Last 15 minutes | Each run looks back 15 minutes. The overlap means a scan is not missed if one run is delayed |
| Trigger condition | Number of Results > 0 | Any row returned by the `where` threshold is a detection |
| Trigger | Once | One alert per run, not one per row |
| Throttle | Off | Not used in the lab. In production, throttling stops the same scan re-alerting every minute for 15 minutes |
| Action | Add to Triggered Alerts | Records the alert in Splunk's Triggered Alerts list |
| Severity | Medium | Reconnaissance is suspicious but not, by itself, a compromise |
| Expires | 24 hours | How long triggered alert records are kept |

- **Verification performed:** the alert is saved and **Enabled**. Splunk's Alerts list shows both lab alerts enabled with a next scheduled time. Scheduler records showed the search executing successfully, with `result_count=1` on some runs.
- **Not verified:** that a **Fired Alert / Triggered Alert** record was created. The alert page captured just after saving shows "There are no fired events for this alert."
- **Next step:**
  ```spl
  index=_internal sourcetype=scheduler savedsearch_name="SOC - Port Scanning Detection"
  | table _time status result_count alert_actions run_time
  ```
  ```spl
  index=_audit action=alert_fired ss_name="SOC - Port Scanning Detection"
  ```
- **Evidence:** the four alert screenshots (settings, trigger and action, saved alert, alerts list). *The scheduler log was not captured in a screenshot.*

---

## Open items not affecting the verified results

These items were observed but not resolved. They do not change the detection results above.

- **Timestamp display offset:** some Splunk searches showed event times three hours behind the endpoint clock (Ubuntu set to Asia/Riyadh, Windows set to Arab Standard Time). The offset equals UTC+3, which suggests a display or time-zone setting, but the cause was not confirmed.
- **KV Store:** Splunk reported a KV Store synchronization failure warning. No lab feature used here depends on the KV Store.
- **License:** the instance runs on a Splunk Enterprise trial license, which has an expiration date.
