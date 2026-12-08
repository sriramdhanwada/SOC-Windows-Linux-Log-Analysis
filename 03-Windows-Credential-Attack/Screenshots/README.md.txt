# Section 03 — Windows Credential Attack

## 1. Overview

This section documents controlled Windows authentication-failure testing, Windows Security Event Log collection, Splunk Cloud detection, scheduled alert validation, and investigation of RDP-related authentication activity.

The objective was to generate Windows authentication events from Kali Linux, forward the resulting Security logs to Splunk Cloud, and develop detections for repeated failed authentication attempts.

**Workflow:** Attack Simulation → Event Generation → Log Collection → Detection → Alert Validation → Investigation

## 2. Lab Environment

| Component | Configuration |
|---|---|
| Attacker system | Kali Linux |
| Attacker IP | `192.168.56.101` |
| Target system | Windows 11 |
| Windows host IP | `192.168.56.1` |
| Network | VirtualBox Host-Only |
| Network range | `192.168.56.0/24` |
| SIEM | Splunk Cloud |
| Windows log source | Windows Security Event Log |
| Primary event | Event ID 4625 |

**Architecture clarification:** Windows 11 was the physical host operating system running VirtualBox, not a separate Windows virtual machine. Kali Linux communicated with the Windows host through the VirtualBox Host-Only network.

## 3. Windows Security Auditing Configuration

Windows Security auditing was configured to record successful and failed logon activity.

The relevant audit category was:

- Logon — Success and Failure

The primary event investigated was:

| Event ID | Description |
|---|---|
| 4625 | An account failed to log on |

This event provides information about the target account, logon type, authentication package, failure status, and source network information where available.

## 4. Controlled SMB Authentication Failure Simulation

A controlled SMB authentication test was performed from Kali Linux against the Windows host.

The objective was to generate failed network authentication attempts and verify that Windows recorded them in its Security Event Log.

The resulting Event ID 4625 evidence showed:

| Field | Observed value |
|---|---|
| Target account | `SOC-Test-User2` |
| Workstation | `KALI` |
| Source IP | `192.168.56.101` |
| Logon Type | `3` — Network |
| Logon Process | `NtLmSsp` |
| Authentication Package | `NTLM` |
| Status | `0xC000006D` |
| Substatus | `0xC000006A` |

The status and substatus were consistent with an unsuccessful authentication attempt caused by invalid credentials.

The exact SMB client command is not reproduced because its original command line is not preserved in the available project record. No unverified command is presented as executed evidence.

## 5. Windows Failed Login Detection in Splunk Cloud

Windows Security events were forwarded to Splunk Cloud for centralized analysis.

The initial search focused on Event ID 4625 from the Windows host.

```spl
index=main host="DESKTOP-5GCNF6M" EventCode=4625
| table _time host TargetUserName Logon_Type
        Authentication_Package Status Sub_Status
        IpAddress Source_Network_Address
| sort -_time
```

This exploratory search was used to inspect the available event fields, identify failed authentication attempts, and examine the accounts and source systems associated with the events.

Both `IpAddress` and `Source_Network_Address` are included for field inspection. Their presence in the search output does not, by itself, establish which field contains the populated source address in every event.

## 6. Five-Minute Failed Login Detection

A threshold-based detection was developed to identify repeated failed logins from a single source within a five-minute time bucket.

```spl
index=main host="DESKTOP-5GCNF6M" EventCode=4625
| eval Source_IP=coalesce(IpAddress, Source_Network_Address)
| bin _time span=5m
| stats count AS Failed_Attempts
        values(TargetUserName) AS Target_Accounts
        by _time Source_IP
| where Failed_Attempts >= 3
| sort -_time
```

### Detection logic

1. Filter Windows Event ID 4625.
2. Normalize the source IP using `coalesce()`.
3. Group events into five-minute time buckets.
4. Count failed authentication attempts.
5. Identify groups containing at least three failures.

**Field-handling note:** The exploratory search in Section 5 displays both possible source-address fields. The detection uses `coalesce()` as a fallback rather than assuming one field is populated. The query should only be simplified to a single field after confirming that field against the raw events.

**Detection limitation:** `bin _time span=5m` creates fixed five-minute time buckets. It is not a continuously rolling five-minute window. Events on opposite sides of a bucket boundary may be counted separately.

## 7. Scheduled Splunk Alert Configuration

A scheduled Splunk alert was configured to identify repeated failed Windows authentication attempts.

| Setting | Configuration |
|---|---|
| Alert name | `Windows - Multiple Failed Logins from Single Source` |
| Schedule | Every five minutes |
| Cron schedule | `*/5 * * * *` |
| Search window | Last 300 seconds |
| Severity | Medium |
| Trigger condition | Number of results greater than zero |
| Trigger action | Add to Triggered Alerts |
| Status | Enabled |

The alert was tested using controlled failed authentication attempts.

## 8. Alert Trigger Validation

**Important distinction: This was a separate validation test, not the main multi-account investigation.**

During alert validation, three failed authentication attempts were generated against `SOC-Test-User2` from Kali Linux.

The scheduled alert triggered after the configured threshold was reached.

This single-account validation test was specifically performed to confirm that the scheduled Splunk alert could detect repeated failures against one account. It was separate from the multi-account Windows investigation documented in Section 05.

### Main Windows investigation results

The main investigation recorded four Windows Event ID 4625 events across three distinct accounts:

| Account | Failed attempts |
|---|---:|
| `SOC-Test-User` | 2 |
| `SOC-Test-User2` | 1 |
| `SOC-Test-User3` | 1 |
| **Total** | **4** |

These figures remain unchanged. The separate alert-validation test is not included in the main investigation's event totals.

## 9. RDP-Related Authentication Investigation

An additional investigation examined Windows authentication activity associated with an RDP connectivity test.

The investigation identified three Event ID 261 RemoteConnectionManager listener connection events.

However, the available evidence did not establish a successful interactive RDP logon:

- No matching Event ID 1149 was identified.
- No corresponding LocalSessionManager logon evidence was identified.
- The observed Event ID 4625 events were Logon Type 3, not Logon Type 10.

Therefore, the evidence supports documenting RDP-related connection activity and failed network authentication, but not a confirmed successful RDP session.

## 10. Screenshot Evidence Inventory

The following screenshots document the configuration, testing, detection, alert validation, and investigation activities in this section.

| No. | Screenshot / Evidence |
|---|---|
| 21 | Windows Security Auditing Configuration |
| 22 | Windows SMB Failed Login — Event ID 4625 |
| 23 | Splunk Windows Failed Login Detection |
| 24 | Windows 5-Minute Failed Login Detection |
| 25 | Windows Failed Login Splunk Alert Configuration |
| 26 | Windows Failed Login Alert Triggered |
| 27 | Windows Failed Login Alert Results |
| 28 | Windows RDP Test User Permissions |
| 29 | Splunk Windows RDP Failed Login Events |
| 30 | Splunk RDP-Associated Failed Login Detection |

## 11. Key Findings

1. Windows Security auditing recorded failed authentication activity.
2. Controlled SMB authentication failures generated Event ID 4625 events.
3. The source system was Kali Linux at `192.168.56.101`.
4. The observed SMB failures used network logon type 3 and NTLM authentication.
5. Splunk Cloud supported Windows failed-login analysis.
6. A five-minute threshold-based detection was developed.
7. The scheduled Splunk alert successfully triggered during a separate single-account validation test.
8. The main Windows investigation recorded four failed logins across three accounts.
9. RDP-related listener activity was observed, but successful interactive RDP authentication was not established.

## 12. Detection Limitations

- Event ID 4625 alone does not establish malicious intent.
- Legitimate users can generate failed logins through mistyped passwords.
- A fixed five-minute time bucket is not equivalent to a rolling five-minute detection window.
- Source IP extraction should be validated against the actual event fields.
- RDP listener connection events do not independently prove successful interactive authentication.
- Alert-validation results and main investigation results represent separate test activities and must be reported separately.

## 13. Conclusion

This section demonstrated Windows authentication-event collection, controlled SMB failure simulation, Splunk-based failed-login detection, and scheduled alert validation.

The separate alert-validation test confirmed that the scheduled alert could trigger when repeated failures against a single account reached the configured threshold. The main investigation independently documented four failed Windows authentication events across three accounts.

The results provide a foundation for cross-platform authentication detection and investigation in the subsequent sections.