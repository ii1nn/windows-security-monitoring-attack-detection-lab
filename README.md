# Windows Security Monitoring & Attack Detection Lab

**Hands-on SIEM monitoring, network attack simulation, log analysis, and detection engineering with Splunk**

> **Project status:** completed home lab (learning environment). Both SPL detection searches were tested against real lab events and returned the expected results (the brute-force search is evidenced up to its aggregation step). Both scheduled alerts are saved and enabled, but **alert firing has not been verified** (see [Limitations](#13-limitations)).

## Contents

1. [Project Overview](#1-project-overview)
2. [My Contributions](#2-my-contributions)
3. [Objectives](#3-objectives)
4. [Architecture](#4-architecture)
5. [Tools and Technologies](#5-tools-and-technologies)
6. [Lab Setup](#6-lab-setup)
7. [Attack Scenarios](#7-attack-scenarios)
8. [Log Sources and Event IDs](#8-log-sources-and-event-ids)
9. [SPL Detection Queries](#9-spl-detection-queries)
10. [Alert Configuration](#10-alert-configuration)
11. [Evidence](#11-evidence)
12. [Findings](#12-findings)
13. [Limitations](#13-limitations)
14. [Lessons Learned](#14-lessons-learned)
15. [Future Improvements](#15-future-improvements)
16. [Repository Structure](#16-repository-structure)
17. [Security and Disclosure Notes](#17-security-and-disclosure-notes)
18. [License](#18-license)

---

## 1. Project Overview

This project follows two common attacker techniques from the attacker's terminal to the analyst's SIEM: **SMB password guessing** and **TCP port scanning**. I built an isolated three-VM lab with a Kali Linux attacker, a Windows 11 endpoint, and Splunk Enterprise on Ubuntu Server. I generated controlled attack activity, collected the endpoint's Windows Security logs with a Splunk Universal Forwarder, and investigated the events in Splunk. I then wrote SPL detection searches and saved them as scheduled alerts.

It answers one practical question: *when an attacker touches a Windows endpoint, what telemetry does Windows produce, and how can an analyst turn it into detection logic?*

| Scenario | Attacker activity | Windows evidence | Detection logic | Validation status |
|---|---|---|---|---|
| SMB brute force | Repeated failed SMB logons with `smbclient` | Event ID **4625** (failed logon, Logon Type 3) | Failed attempts per source IP per 5-minute window | Aggregation validated on lab events (final `where` step not captured in a screenshot); alert saved and enabled; firing not verified |
| Port scanning | Nmap TCP connect / service scan | Event ID **5157** (WFP blocked connection) | Distinct destination ports per source IP per 1-minute window | SPL search validated on lab events; scheduled runs recorded `result_count=1`; firing not verified |

**What this project demonstrates for a SOC role:**

- Understanding how endpoint telemetry is produced, including the audit policy needed before an event exists at all.
- Building and verifying a log pipeline from endpoint to SIEM.
- Correlating attacker activity with defender evidence: source IP, target, account, logon type, destination port.
- Writing SPL with time bucketing, aggregation, distinct counts, and thresholds.
- Structured troubleshooting, and clear reporting of what is verified and what is not.

Detailed write-ups are in [`docs/`](docs/). The full report is [`docs/Project_Documentation.pdf`](docs/Project_Documentation.pdf).

## 2. My Contributions

I personally designed, built, tested, and documented this lab. My hands-on work included:

- **Lab design and build:** created the three VirtualBox VMs on an isolated Host-Only network (192.168.56.0/24) and assigned each machine its role and address.
- **SIEM deployment:** installed Splunk Enterprise 10.6.1.1 on Ubuntu Server under `/opt/splunk`, started it and checked its status, configured receiving on TCP 9997, and used Splunk Web for the SIEM investigation.
- **Log collection:** installed the Splunk Universal Forwarder on Windows and configured `inputs.conf` (Security and Sysmon Operational channels → `index=main`) and forwarding to 192.168.56.10:9997. I then verified that Windows Security events from `SOC-Windows` were indexed.
- **Endpoint configuration:** enabled *Filtering Platform Connection* failure auditing with `auditpol`, and created firewall rules scoped to the attacker's IP address instead of disabling the firewall.
- **Attack simulation:** generated failed SMB logons with `smbclient` and ran `nmap -sT -sV` against the lab endpoint only.
- **Investigation:** analyzed Event IDs 4625 and 5157 in Splunk and extracted the account, logon type, workstation, failure reason, source and destination addresses, and destination port.
- **Detection engineering:** wrote and debugged both SPL searches and saved them as scheduled alerts with cron schedules, trigger conditions, and severity.
- **Troubleshooting:** diagnosed the missing 5157 events (audit policy), a mistyped `auditpol` command, empty source-IP fields (wrong field name), and SPL syntax and pipeline-order errors.
- **Documentation:** captured the screenshot evidence and recorded the results, limitations, and unverified items.

## 3. Objectives

- Build an isolated lab network with a separate attacker, endpoint, and SIEM.
- Forward Windows Security logs from the endpoint to Splunk and confirm that they are indexed.
- Simulate authentication failures and network scanning from a known attacker IP.
- Find the right Windows events, extract the fields that matter (who, from where, to what), and correlate them with the attacker activity.
- Write SPL detection logic with explicit thresholds and save it as scheduled alerts.
- Document what worked, what broke, and what remains unverified.

## 4. Architecture

| Role | OS / Software | IP address | Purpose |
|---|---|---|---|
| Attacker | Kali Linux | 192.168.56.102 | Controlled scanning and SMB logon attempts |
| Monitored endpoint | Windows 11 Home (`SOC-Windows`) | 192.168.56.20 | Generates Security / Sysmon telemetry; runs the Universal Forwarder |
| SIEM | Ubuntu Server 24.04.5 + Splunk Enterprise 10.6.1.1 | 192.168.56.10 | Receives, indexes, and searches events (Splunk Web on :8000) |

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

**Network:** VirtualBox Host-Only network, `192.168.56.0/24`.
**Data flow:** Kali → (attack traffic) → Windows → (Security / Sysmon logs) → Universal Forwarder → (TCP 9997) → Splunk Enterprise → SPL detections → scheduled alerts.

I chose a **Host-Only** network so that the attack traffic stays between the lab VMs and never reaches my home network or the internet. Kali comes with the offensive tooling I needed (Nmap, smbclient, netcat). Windows endpoints are among the most commonly monitored assets in a SOC. Splunk runs on a separate Ubuntu server so that the SIEM is not on the same host it monitors, which mirrors a real deployment.

See [`docs/Lab_Architecture.md`](docs/Lab_Architecture.md).

## 5. Tools and Technologies

| Category | Tools |
|---|---|
| Virtualization | Oracle VirtualBox (Host-Only networking) |
| SIEM | Splunk Enterprise 10.6.1.1, Splunk Universal Forwarder, SPL |
| Endpoint telemetry | Windows Security Event Log, Sysmon (Operational log configured as an input), Windows Filtering Platform auditing |
| Endpoint controls | Windows Defender Firewall, `auditpol`, PowerShell (`Get-WinEvent`, `New-NetFirewallRule`, `Get-NetFirewallProfile`) |
| Attack simulation | Kali Linux, Nmap, smbclient, netcat |

## 6. Lab Setup

Full steps and commands are in [`docs/Technical_Implementation.md`](docs/Technical_Implementation.md). In summary:

1. **VirtualBox:** created three VMs (`SOC-Windows`, `SOC_Splunk`, Kali) on one Host-Only network and assigned static addresses in 192.168.56.0/24.
2. **Splunk Enterprise on Ubuntu:** installed under `/opt/splunk`, started and checked with `splunk start` / `splunk status`, configured to receive forwarded data on TCP 9997, and accessed Splunk Web at `http://192.168.56.10:8000`.
3. **Universal Forwarder on Windows:** configured `inputs.conf` to collect the `Security` and `Microsoft-Windows-Sysmon/Operational` event logs into `index=main`, and configured `outputs.conf` to forward to `192.168.56.10:9997`. Connectivity was checked with `Test-NetConnection 192.168.56.10 -Port 9997`.
4. **Pipeline check:** confirmed that Windows Security events from `host="SOC-Windows"` with `sourcetype="WinEventLog:security"` were searchable in Splunk.
5. **Windows audit policy:** enabled failure auditing for the *Filtering Platform Connection* subcategory so that blocked inbound connections produce Event ID 5157.

> **Evidence note:** steps 2 and 3 (Splunk service commands, receiving port, forwarder configuration, and the connectivity test) are documented from my lab notes and are not captured in screenshots. The indexed Security-log events in step 4 confirm that the forwarding path worked.

```ini
# inputs.conf (Universal Forwarder)
[WinEventLog://Security]
disabled = 0
index = main
renderXml = false

[WinEventLog://Microsoft-Windows-Sysmon/Operational]
disabled = 0
index = main
renderXml = false
```

## 7. Attack Scenarios

### Scenario 1: SMB Brute Force (Event ID 4625)

From Kali, I confirmed that TCP 445 was reachable (`nc -nvz -w 3 192.168.56.20 445` → open). I then ran repeated SMB logon attempts with wrong credentials:

```bash
smbclient -L //192.168.56.20 -U 'SOC-WINDOWS\vboxuser'
# session setup failed: NT_STATUS_LOGON_FAILURE   (x4)
```

On the Splunk side, each attempt appeared as a Windows **Event ID 4625**. The events showed:

- **Target account:** `vboxuser`. The first `Account_Name` value is `-`, which is the event's *Subject* field. The second is the account that failed to log on.
- **Logon Type:** `3` (network logon), which is what SMB authentication produces.
- **Workstation_Name:** `KALI`.
- **Failure_Reason:** "Unknown user name or bad password."
- **Source_Network_Address:** `192.168.56.102` (Kali).

Analysis: [`docs/Brute_Force_Analysis.md`](docs/Brute_Force_Analysis.md)

### Scenario 2: Port Scanning (Event ID 5157)

**Firewall test before the scan.** All Windows Firewall profiles stayed enabled. Before scanning, I tested a scoped block rule:

1. Created the inbound rule **SOC Lab - Block SMB from Kali**, which blocks TCP 445 from 192.168.56.102 only.
2. Tested from Kali with `nc -vz -w 3 192.168.56.20 445`. The connection **timed out**, which confirmed that SMB was blocked.
3. **Removed** the blocking rule to restore SMB connectivity for the rest of the lab.
4. With connectivity restored, ran the Nmap scanning tests.

From Kali I then ran a TCP connect and service-detection scan against the Windows endpoint only:

```bash
nmap -sT -sV 192.168.56.20
```

The scan produced two separate sets of evidence:

| View | Source | What it showed |
|---|---|---|
| Attacker (Nmap output) | `nmap -sT -sV 192.168.56.20` | Host up. **TCP 445 open** (microsoft-ds). **999 ports filtered** |
| Defender (Windows / Splunk) | Event ID **5157**, "The Windows Filtering Platform has blocked a connection" | **Blocked** connections from `192.168.56.102` to `192.168.56.20` on **TCP 135** and **TCP 139** |

TCP 135 and 139 were *blocked connections* recorded by Windows, not open ports. TCP 445 was the only port Nmap reported as open. The 5157 events were only logged after I enabled *Filtering Platform Connection* failure auditing. In Splunk I extracted `Source_Address`, `Destination_Address`, and `Destination_Port` from them.

Analysis: [`docs/Port_Scanning_Analysis.md`](docs/Port_Scanning_Analysis.md)

## 8. Log Sources and Event IDs

| Source | Splunk sourcetype / input | Event ID | Meaning | Used for |
|---|---|---|---|---|
| Windows Security log | `WinEventLog:security` | 4625 | An account failed to log on | SMB brute-force detection |
| Windows Security log (WFP auditing) | `WinEventLog:security` | 5157 | Windows Filtering Platform blocked a connection | Port-scan detection |
| Sysmon Operational log | `WinEventLog://Microsoft-Windows-Sysmon/Operational` | — | Process / network telemetry | Configured as an input; not used in these detections |

## 9. SPL Detection Queries

The SPL files are in [`detections/`](detections/). Each command is explained in [`docs/Technical_Implementation.md`](docs/Technical_Implementation.md#7-spl-search-and-detection-engineering).

**SMB brute force:** [`detections/SMB_Brute_Force.spl`](detections/SMB_Brute_Force.spl)

```spl
index=main EventCode=4625
| search Source_Network_Address="192.168.56.102"
| bin _time span=5m
| stats count as Failed_Attempts by _time Source_Network_Address
| where Failed_Attempts >= 2
```

**Port scanning:** [`detections/Port_Scanning.spl`](detections/Port_Scanning.spl)

```spl
index=main host="SOC-Windows" EventCode=5157
| bin _time span=1m
| stats dc(Destination_Port) as Unique_Ports by _time Source_Address
| where Unique_Ports >= 2
```

> **About the thresholds:** `>= 2` failed logons per 5 minutes and `>= 2` distinct ports per minute are **lab thresholds**. They are set low so that a small, controlled test meets the threshold. In production they would be tuned against a baseline of normal activity, and allow-lists would be added for known scanners and service accounts. The brute-force query is also scoped to the known attacker IP for the lab. A production version would group by every source instead.

## 10. Alert Configuration

Both searches were saved as scheduled alerts. Both appear in Splunk's Alerts list as **Enabled**.

| Setting | SOC - Port Scanning Detection |
|---|---|
| Alert type | Scheduled, cron schedule |
| Cron expression | `* * * * *` (every minute) |
| Time range | Last 15 minutes |
| Trigger condition | Number of Results is greater than 0 |
| Trigger | Once |
| Throttle | Off |
| Action | Add to Triggered Alerts |
| Severity | Medium |
| Expires | 24 hours |

**SOC - SMB Brute Force Detection** was also saved as a scheduled alert and is enabled. Its full settings are not captured in a screenshot.

**Validation status:** the port-scan search returns matching results, and Splunk's scheduler records showed successful executions with `result_count=1`. **I did not conclusively verify that the alert action produced a Fired Alert.** The alert page captured right after saving shows "There are no fired events for this alert." See [Limitations](#13-limitations).

## 11. Evidence

The screenshot evidence is included in the full report, [`docs/Project_Documentation.pdf`](docs/Project_Documentation.pdf). Standalone image files are not published in this repository. All screenshots are unedited originals. They cover:

| # | Evidence | What it shows |
|---|---|---|
| 1 | VirtualBox: three lab VMs running | `SOC-Windows`, `SOC_Splunk` (Ubuntu, 4 GB RAM, 2 vCPU), and Kali all running |
| 2 | Splunk Web home | Splunk Enterprise reachable at `192.168.56.10:8000` |
| 3 | Kali smbclient failed logons | Port 445 open; four `NT_STATUS_LOGON_FAILURE` attempts |
| 4 | 4625: account and logon type | Four 4625 events, account `vboxuser`, Logon Type 3 |
| 5 | 4625: workstation and failure reason | Workstation `KALI`, "Unknown user name or bad password", Splunk 10.6.1.1 |
| 6 | 4625: failed attempts per 5 minutes | Aggregation by `_time` and `Source_Network_Address=192.168.56.102` |
| 7 | Windows local 4625 via PowerShell | `Get-WinEvent` confirms 4625 on the endpoint itself (separate test run, 12 Dec) |
| 8 | Firewall profiles enabled | Domain, Private, and Public profiles all enabled |
| 9 | Firewall rule: block SMB from Kali | Inbound block rule scoped to TCP 445 and remote address 192.168.56.102 (later removed to restore connectivity) |
| 10 | Kali nc timed out | The block rule takes effect: SMB connection times out (tested before the rule was removed) |
| 11 | Nmap scan | `nmap -sT -sV`: 445 open, 999 filtered |
| 12 | auditpol and Event 5157 | "No Auditing" → mistyped `audit` → correct `auditpol` → 5157 events appear |
| 13 | 5157 indexed in Splunk | 5157 events from `SOC-Windows` searchable in Splunk |
| 14 | 5157 source / destination / port | `192.168.56.102 → 192.168.56.20` on ports 135 and 139 |
| 15 | Alert settings | Scheduled, cron `* * * * *`, last 15 minutes |
| 16 | Alert trigger and action | Results > 0, once, Add to Triggered Alerts, Medium |
| 17 | Alert saved | Alert enabled. No fired events at the time of capture |
| 18 | Alerts list | Both alerts enabled and scheduled |

**Not captured in screenshots:** the Splunk `start`/`status` commands, the receiving-port configuration, `inputs.conf`/`outputs.conf`, `Test-NetConnection`, the forwarder service status, Sysmon events in Splunk, the ICMP allow rule and ping test, the scheduler log, and the brute-force search with its final `where` step. These steps are documented from lab notes.

## 12. Findings

1. **The Windows Security log pipeline is verified end to end.** Event IDs 4625 and 5157 from `SOC-Windows` were indexed in `index=main` and could be searched in Splunk. (Sysmon was configured as an input but was not part of this verification.)
2. **SMB brute force is clearly visible in 4625.** Each failed `smbclient` attempt produced a 4625 event with Logon Type 3, target account `vboxuser`, workstation `KALI`, and source IP 192.168.56.102. The attacker side and the defender side line up one to one: four failed attempts in the terminal, four 4625 events in Splunk.
3. **Port scanning is only visible if the right audit policy is on.** Initially, *Filtering Platform Connection* was set to **No Auditing**, so no 5157 events were logged. After enabling failure auditing, the blocked scan traffic appeared as 5157 events with the attacker IP, target IP, and destination port.
4. **Nmap output and firewall logs are different views of scan activity.** Nmap reported **TCP 445 open** and 999 ports *filtered*. Separately, Windows logged 5157 blocked connections from Kali only on **TCP 135 and 139** in the captured results. TCP 445 does not appear among the blocked events. The detection is therefore built on the events Windows actually wrote, not on the assumption that every probe is logged.
5. **Both SPL searches return the expected results on lab data.** The port-scan search counts two distinct blocked ports (135, 139) from one source within a single minute, which meets its threshold. The 4625 aggregation returns 5-minute windows with two failed attempts from Kali. This validates the **search logic** only. It does not confirm that the alerts fired (see Limitations).

## 13. Limitations

These limitations affect how the results should be read:

- **Fired alerts not verified.** Both alerts are enabled and the port-scan search runs on schedule (scheduler records showed `result_count=1`). I did not confirm that a Fired Alert or Triggered Alert entry was created.
- **Lab thresholds.** `>= 2` failed logons / `>= 2` distinct ports are deliberately low and would be noisy in production.
- **Timestamp offset in some searches.** In some Splunk searches, event times appeared three hours behind the endpoint's local clock (Ubuntu: Asia/Riyadh; Windows: Arab Standard Time). The offset matches UTC+3, but the root cause was not confirmed. Read the times in the screenshots as relative ordering within each search, not as exact local times.
- **Scope of evidence.** Sysmon was configured as an input, but neither detection uses Sysmon events. The Nmap scan behind the 5157 results in screenshot 14 was not captured separately. The brute-force search is shown in screenshots before its final `where` step. Several setup steps are documented from lab notes without screenshots (see [Evidence](#11-evidence)).

## 14. Lessons Learned

- **Telemetry is a configuration decision.** Event 5157 did not exist until I changed the audit policy. In a SOC, a missing detection is often a missing log source rather than a missing rule.
- **Verify every hop of the pipeline.** I checked the service, then the port, then the configuration, then the indexed data. "The forwarder is running" is not the same as "the events are searchable."
- **Know the event schema.** Event 4625 carries two account names (subject and target). The source IP is in `Source_Network_Address`, not `IpAddress`. Using the wrong field name gave an empty column. The correct one gave a search that returns the attacker's IP.
- **SPL command order matters.** `bin` must run before `stats` so that results can be grouped by time window. `where` runs on the aggregated field. A `table` or a second `stats` placed too early discards fields that later commands need.
- **Use narrow firewall changes.** I scoped rules to the attacker's IP and specific ports instead of disabling the firewall, so the endpoint stayed protected while still producing useful telemetry.
- **Say what is not verified.** Recording what is *not* proven (alert firing, the timestamp root cause) is part of an honest investigation.

## 15. Future Improvements

- Confirm alert firing with `index=_internal sourcetype=scheduler` and `index=_audit action=alert_fired`, and capture the evidence.
- Resolve the timestamp offset (Splunk user time zone preference, `TZ` in `props.conf`, and endpoint/server clock sync).
- Generalize the brute-force rule to all sources, and add a correlation for success-after-failure (4625 followed by 4624).
- Add a 5152 (packet drop) and Sysmon Event ID 3 (network connection) view to cover scan traffic that 5157 does not record.
- Tune thresholds against a baseline, and add the MITRE ATT&CK technique IDs referenced in the analysis documents (T1110 Brute Force, T1046 Network Service Discovery) to the alert metadata.
- Build a Splunk dashboard for both scenarios.

## 16. Repository Structure

```
├── README.md
├── docs/
│   ├── Project_Documentation.pdf
│   ├── Lab_Architecture.md
│   ├── Technical_Implementation.md
│   ├── Troubleshooting_and_Resolutions.md
│   ├── Brute_Force_Analysis.md
│   └── Port_Scanning_Analysis.md
├── detections/
│   ├── SMB_Brute_Force.spl
│   └── Port_Scanning.spl
├── LICENSE
└── .gitignore
```

## 17. Security and Disclosure Notes

- **No credentials are published.** No passwords, API keys, tokens, or Splunk secrets appear in the documentation, SPL files, or the screenshots in the PDF report. The `smbclient` password prompts in the screenshots do not echo input.
- **IP addresses:** all addresses (192.168.56.0/24) are private RFC 1918 addresses on an isolated VirtualBox Host-Only network. They cannot be reached from the internet and are kept because they are needed to follow the investigation.
- **Account and host names:** `vboxuser` (VirtualBox's default local account), the host names `SOC-Windows` and `KALI`, and the Splunk `admin` account exist only in this lab. None of them belong to a production system. In any real deployment, default account names and passwords would be changed.
- **Excluded from the repository:** standalone screenshots and image files (the screenshot evidence is in the PDF report), VM disks and snapshots, installers, configuration files that may hold secrets, and working folders (see [`.gitignore`](.gitignore)).

## 18. License

Original content in this repository (SPL queries and documentation) is released under the [MIT License](LICENSE).

Screenshots in the PDF report show third-party software interfaces (Splunk, Microsoft Windows, Kali Linux, Oracle VirtualBox). All product names, logos, and trademarks belong to their respective owners. The MIT License does not grant any rights to third-party content or trademarks.

---

*This is a personal home lab built for learning and portfolio purposes. All attack activity was performed only against my own isolated virtual machines.*
