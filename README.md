# Windows & Linux Log Analysis Lab

A hands-on Security Operations Center (SOC) project focused on collecting, monitoring, detecting, and investigating authentication activity across Windows and Linux systems using Splunk Cloud.

**Investigation Workflow:**

Controlled Attack Simulation → Log Collection → Detection Engineering → Investigation → Documentation

## Project Overview

| Category | Details |
|---|---|
| Project | Windows & Linux Log Analysis Lab |
| SIEM | Splunk Cloud |
| Attacker / Test Source | Kali Linux |
| Windows Target | Windows 11 |
| Linux Target | Ubuntu Server |
| Log Collection | Splunk Universal Forwarder |
| Windows Logs | Windows Security Event Logs |
| Linux Logs | `/var/log/auth.log` |
| Detection Language | Splunk Search Processing Language (SPL) |
| Investigation Focus | Failed logins, password spraying, SSH authentication, and authentication sequences |

## Lab Architecture

| System | Role | IP Address |
|---|---|---|
| Kali Linux | Attacker / Test Source | `192.168.56.101` |
| Windows 11 | Windows Target | `192.168.56.1` |
| Ubuntu Server | Linux Target (`ubuntu-soc`) | `192.168.56.104` |
| Splunk Cloud | SIEM | Cloud-hosted |

### Architecture Notes

- Kali Linux generated controlled authentication test activity.
- Windows 11 generated Security Event Logs, including failed network logon events.
- Ubuntu Server generated SSH authentication records in `/var/log/auth.log`.
- Splunk Universal Forwarder collected and forwarded logs from Windows and Ubuntu to Splunk Cloud.
- Splunk searches were used to detect, classify, and investigate authentication activity.

**Lab limitation:** The Windows target was the host machine using its VirtualBox Host-Only network interface, not a separate Windows virtual machine.

## Repository Structure

| Folder | Description |
|---|---|
| [01 – Lab Setup and Network Configuration](01-Lab-Setup-and-Network-Configuration/) | Lab architecture, network configuration, system connectivity, and initial setup evidence. |
| [02 – Linux Log Collection and SSH Attack](02-Linux-Log-Collection-and-SSH-Attack/) | Ubuntu log collection, SSH configuration, controlled authentication tests, and Linux log validation. |
| [03 – Windows Credential Attack](03-Windows-Credential-Attack/) | Windows auditing, controlled SMB authentication tests, Event ID 4625 analysis, and alert validation. |
| [04 – Detection Engineering](04-Detection-Engineering/) | Cross-platform authentication detection, password-spraying classification, negative tests, and detection validation. |
| [05 – Investigation Timeline](05-Investigation-Timeline/) | Authentication timelines, investigation findings, privilege checks, and cross-platform event analysis. |
| [Reports](Reports/) | Final investigation report in DOCX and PDF formats. |

## Detection Engineering

### 1. Windows Failed Logon Detection

**Objective:** Identify failed Windows network logons using Security Event ID 4625 and group them by source IP and time interval.

```spl
index=* EventCode=4625
| eval Source_IP=coalesce(IpAddress, Source_Network_Address)
| bin _time span=5m
| stats count AS Failed_Attempts
        values(TargetUserName) AS Target_Accounts
        dc(TargetUserName) AS Unique_Accounts
        by _time Source_IP
| where Failed_Attempts >= 3
| sort -_time
```

**Detection logic:**
- Event ID 4625 represents a failed logon.
- Events are grouped into five-minute time buckets.
- The search counts failed attempts and distinct target accounts for each source IP.
- Three or more failures from the same source are surfaced for investigation.

**False-positive considerations:** Mistyped passwords, expired credentials, saved credentials, and legitimate administrative activity can generate repeated failures.

### 2. Linux SSH Failed Authentication Detection

**Objective:** Extract usernames and source IP addresses from Ubuntu SSH authentication failures.

```spl
index=* host="ubuntu-soc" "Failed password"
| rex field=_raw "Failed password for (?:invalid user )?(?<Target_User>\S+) from (?<Source_IP>\d{1,3}(?:\.\d{1,3}){3})"
| bin _time span=5m
| stats count AS Failed_Attempts
        values(Target_User) AS Target_Users
        by _time Source_IP
| where Failed_Attempts >= 3
| sort -_time
```

**Detection logic:**
- Searches Linux authentication records for SSH failed-password messages.
- Extracts the attempted username and source IP.
- Groups failures into five-minute buckets.
- Highlights sources with at least three failures.

**False-positive considerations:** User input errors, automated SSH clients, scheduled tasks, and misconfigured services can generate repeated failures.

### 3. Password-Spraying Classification

**Objective:** Distinguish password spraying from repeated password failures against a single account.

```spl
index=* EventCode=4625
| eval Source_IP=coalesce(IpAddress, Source_Network_Address)
| bin _time span=5m
| stats count AS Failed_Attempts
        dc(TargetUserName) AS Unique_Accounts
        values(TargetUserName) AS Target_Accounts
        by _time Source_IP
| eval Detection_Type=if(
    Unique_Accounts >= 3,
    "Possible Password Spraying",
    "Repeated Failed Logins"
  )
| sort -_time
```

| Observed pattern | Classification |
|---|---|
| Repeated failures against one account | Repeated failed logins |
| Failures against three or more distinct accounts from one source | Possible password spraying |
| Failures followed by successful authentication | Requires sequence-based investigation |

The same classification principle was applied to Linux SSH authentication activity.

**Detection limitation:** These searches use fixed five-minute time buckets, not rolling five-minute windows. Activity spanning two bucket boundaries may be split. Production detections may require rolling-window logic and additional tuning.

**Field note:** `coalesce()` checks `IpAddress` first and falls back to `Source_Network_Address`. The actual extracted field should be verified against the indexed Windows events.

## Detection Validation and Evidence

### Windows Alert Configuration

The Windows failed-login alert was configured with:

- Alert name: `Windows - Multiple Failed Logins from Single Source`
- Search interval: Five minutes
- Schedule: Every five minutes
- Severity: Medium
- Trigger condition: Results greater than zero
- Triggered action: Add to Triggered Alerts

The alert was verified during controlled testing.

![Windows Failed Login Alert Configuration](03-Windows-Credential-Attack/25-Windows%20failed%20login%20splunk%20alert%20configuration.png)

### Windows Alert Triggered

Controlled SMB authentication failures generated Windows Security Event ID 4625 records. The scheduled Splunk alert was verified to trigger during testing.

![Windows Failed Login Alert Triggered](03-Windows-Credential-Attack/26-windoes%20failed%20login%20alert%20triggered.png)

### Cross-Platform Investigation

Windows and Linux authentication activity was examined together.

The investigation summary classified 12 authentication events:

- 6 Linux failed authentications
- 2 Linux successful authentications
- 4 Windows failed authentications

A separate raw-event search returned 27 matching events:

- 23 Linux events
- 4 Windows events

These are different search results with different scopes.

![Cross-Platform Authentication Investigation](05-Investigation-Timeline/46-cross%20platform%20authentication%20investigation.png)

![Cross-Platform Raw Event Count](05-Investigation-Timeline/47_Cross_Platform_Raw_Event_Count.png)

## Investigation Findings

### Windows Authentication Activity

- Four failed Windows authentication events were identified.
- The failures involved three distinct target accounts.
- The events occurred within approximately 55 seconds.
- The observed failures used Windows Security Event ID 4625.
- The test activity originated from the Kali system.
- No matching successful network logon from the Kali source was identified in the available investigation data. This does not establish that no successful authentication occurred outside the reviewed data.

### Linux SSH Authentication Activity

- Three SSH authentication failures against three different accounts were observed within approximately 46 seconds.
- A separate failed-to-successful SSH authentication sequence was identified for the `soc-test` account.
- The successful authentication originated from the Kali test source.
- The account was verified as a standard Linux user without sudo privileges.
- No evidence of privilege escalation was identified in the reviewed records.

### Overall Assessment

The lab demonstrated authentication monitoring, password-spraying detection logic, negative-test validation, and cross-platform investigation.

The observed failed-to-successful authentication sequence warranted investigation, but was not sufficient on its own to establish account compromise.

## MITRE ATT&CK Mapping

| Technique ID | Technique | Relevance |
|---|---|---|
| T1110 | Brute Force | General category for repeated authentication attempts. |
| T1110.001 | Password Guessing | Relevant to controlled repeated password-failure testing. |
| T1110.003 | Password Spraying | Relevant to authentication attempts distributed across multiple accounts. |

These mappings describe the behavior represented by the lab scenarios. They do not independently establish malicious intent or attribute activity to a real threat actor.

## False Positives and Detection Limitations

| Detection | Potential false positives / limitations |
|---|---|
| Windows failed logons | Mistyped passwords, expired credentials, saved credentials, or legitimate administrative activity. |
| Linux SSH failures | User input errors, automated SSH clients, scheduled tasks, or misconfigured services. |
| Password spraying | Legitimate authentication activity involving multiple accounts from a shared NAT, proxy, or administrative workstation. |
| Failed-to-successful sequence | A legitimate user may enter an incorrect password before successfully authenticating. |
| Five-minute threshold searches | Fixed time buckets can split activity across bucket boundaries. |

Detection results should be evaluated alongside source IP, account context, authentication type, event sequence, and other available telemetry.

## Lessons Learned

1. **Log source configuration matters.** A sourcetype typo (`linuc_secure`) prevented the intended Linux log classification. Correcting it to `linux_secure` was necessary for consistent log handling.

2. **Validate data before writing detections.** Confirming that Windows Event ID 4625 and Linux SSH authentication records reached Splunk was essential before developing searches.

3. **Authentication failures need context.** Three failures against one account are not equivalent to failures distributed across several accounts.

4. **Negative testing is important.** Testing repeated failures against a single account helped verify that the password-spraying classification did not automatically label every group of failures as spraying.

5. **Successful authentication changes the investigation.** A failed-to-successful sequence deserves further review, but does not independently prove compromise.

6. **Correlation requires consistent fields.** Windows and Linux record authentication activity differently. Extracting and normalizing usernames, source IPs, timestamps, and outcomes makes cross-platform analysis more effective.

7. **Evidence and conclusions must be separated.** A detection identifies activity that deserves investigation. The analyst must validate the evidence before declaring an incident.

## Post-Lab Cleanup

After completing the controlled tests, the Windows environment was reviewed and temporary test configurations were cleaned up.

- Deleted temporary Windows test accounts and verified their removal.
- Removed temporary custom inbound firewall rules created for the RDP and SMB tests.
- Disabled Remote Desktop by setting `fDenyTSConnections=1`.
- Preserved the required audit policy settings and retained investigation evidence.
- Kept the SMB server service running; no custom SMB shares were created.

The cleanup actions are documented in **Appendix C** of the final investigation report.

**Important:** The SMB service and TCP 445 listener remained present after the temporary firewall rule was removed. A listening port alone does not establish that remote access is possible.

## Tools and Technologies

- Kali Linux
- Windows 11
- Ubuntu Server
- Splunk Cloud
- Splunk Universal Forwarder
- Windows Security Event Logs
- Linux `/var/log/auth.log`
- Secure Shell (SSH)
- Server Message Block (SMB)
- Splunk Search Processing Language (SPL)
- MITRE ATT&CK

## Skills Demonstrated

- SIEM log ingestion and validation
- Windows Security Event Log analysis
- Linux SSH authentication log analysis
- SPL search development and field extraction
- Authentication failure monitoring
- Password-spraying detection and classification
- Positive and negative detection testing
- Scheduled alert configuration and validation
- Cross-platform event correlation
- Authentication timeline reconstruction
- Account privilege investigation
- Evidence collection and incident documentation
- Post-lab security cleanup

## Project Report

The complete investigation report is available in the [Reports](Reports/) directory:

- `SOC_Project_2_Investigation_Report_Final.docx`
- `SOC_Project_2_Investigation_Report_Final.pdf`

The report contains the detailed methodology, investigation timeline, technical findings, limitations, evidence references, and post-lab cleanup documentation.

## Final Outcome

This project provided practical experience with the end-to-end SOC investigation workflow across Windows and Linux systems.

It demonstrated how to collect endpoint authentication logs, develop and validate SIEM detections, investigate suspicious authentication patterns, correlate activity across operating systems, and document findings with supporting evidence.

The project reinforced the importance of detection validation, false-positive analysis, accurate conclusions, and secure lab cleanup.
