# Scenario 1: SMB Brute Force Detection (Event ID 4625)

*The screenshot evidence for this scenario is included in the [project report](Project_Documentation.pdf).*

## Why SMB

SMB (TCP 445) is the Windows file-sharing and remote-administration protocol, and a common target for password guessing and lateral movement. Every SMB authentication attempt is a **network logon**, so failures are recorded in the Windows Security log with a source IP address. That makes SMB a clear first scenario for authentication monitoring.

## 1. Attacker activity (Kali, 192.168.56.102)

```bash
nc -nvz -w 3 192.168.56.20 445
# (UNKNOWN) [192.168.56.20] 445 (microsoft-ds) open

smbclient -L //192.168.56.20 -U 'SOC-WINDOWS\vboxuser'
# Password for [SOC-WINDOWS\vboxuser]:
# session setup failed: NT_STATUS_LOGON_FAILURE      ← repeated 4 times
```

- `nc -nvz` confirms that the SMB port is reachable before the attempts start.
- `smbclient -L` tries to list shares on the target, which requires authentication. An incorrect password produces `NT_STATUS_LOGON_FAILURE` on the attacker side and a 4625 event on the endpoint.

## 2. Defender view: Event ID 4625 in Splunk

```spl
index=main host="SOC-Windows" sourcetype="WinEventLog:security" EventCode=4625
| table _time Account_Name TargetUserName IpAddress Workstation_Name Logon_Type Failure_Reason
```

**Result:** 4 events, one per attempt.

| Field | Value | Interpretation |
|---|---|---|
| `Account_Name` | `-` / `vboxuser` | 4625 has two account blocks. *Subject* (`-`) is the local requester, which is empty for a network logon. *Account For Which Logon Failed* (`vboxuser`) is the **targeted account**. |
| `Logon_Type` | `3` | **Network logon**. SMB, mapped drives, and other remote authentication use this type. Type 2 (interactive) or 10 (RDP) would point to a different attack path. |
| `Workstation_Name` | `KALI` | The NetBIOS name the client reported. It is supplied by the client, so it can be spoofed. Useful context, but not proof. |
| `Failure_Reason` | Unknown user name or bad password. | The credentials were wrong. This is password guessing, not a disabled or locked account. |
| `Source_Network_Address` | `192.168.56.102` | The attacker's IP. This is the field the detection groups on. |

The `IpAddress` and `TargetUserName` columns are empty because they are XML field names. With `renderXml = false`, Splunk extracts the source as `Source_Network_Address`, so the detection uses that field.

Failed logons were also confirmed locally on the endpoint during a separate test run (12 Dec):

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=(Get-Date).AddHours(-1)} -MaxEvents 10
# 4625  An account failed to log on....
```

## 3. Aggregation and detection

```spl
index=main host="SOC-Windows" EventCode=4625 Source_Network_Address="192.168.56.102"
| bin _time span=5m
| stats count as Failed_Attempts by _time Source_Network_Address
```

Over 24 hours: 7 events in 4 five-minute windows, with counts of **2, 2, 1, 2**.

Final rule ([`detections/SMB_Brute_Force.spl`](../detections/SMB_Brute_Force.spl)):

```spl
index=main EventCode=4625
| search Source_Network_Address="192.168.56.102"
| bin _time span=5m
| stats count as Failed_Attempts by _time Source_Network_Address
| where Failed_Attempts >= 2
```

Applied to the data above, the `where` clause keeps the three windows with 2 failures and drops the window with 1.

## 4. Threshold

`>= 2 failures in 5 minutes` is a **lab threshold**. It was chosen so that a short, manual test produces a match. In a real environment:

- Users mistype passwords, so 2 failures is normal noise. Production rules usually start around 5–10+ failures per source per window and are tuned against a baseline.
- The rule would group by **every** source (no hard-coded IP), and possibly by target account, to separate *one source → many accounts* (password spraying) from *one source → one account* (brute force).
- A follow-up correlation would flag a **4624 success after a 4625 burst** from the same source, which indicates a guessed password.

## 5. Alert

Saved as the scheduled alert **SOC - SMB Brute Force Detection**. It is listed as **Enabled** in Splunk's Alerts page. *Its trigger settings were not captured in a screenshot, and there is no evidence that it fired.*

## 6. Analyst summary

> Between 21:39 and 21:40 (Splunk display time, 7 Dec 2026), host `SOC-Windows` recorded four failed network logons (4625, Logon Type 3) for local account `vboxuser`, all from 192.168.56.102 (workstation `KALI`), with reason "unknown user name or bad password". No successful logon from that source was investigated in this scenario. The activity matches the controlled smbclient test.

*Timestamp note: these Splunk times appear three hours behind the endpoint's local clock. See the limitations in the README.*

MITRE ATT&CK: T1110 – Brute Force (T1110.001 Password Guessing).
