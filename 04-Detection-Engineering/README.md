# Section 04 — Detection Engineering

## 1. Overview

This section documents the development and validation of authentication-based security detections across Windows and Linux systems using Splunk Cloud.

The objective was to develop reusable detection logic for authentication failures, password spraying, successful SSH authentication, and suspicious failed-to-successful login sequences.

The detection workflow included:

- Cross-platform authentication monitoring.
- Generalized authentication detection.
- Windows password-spraying detection.
- Linux password-spraying detection.
- Positive and negative detection testing.
- Successful SSH authentication monitoring.
- Correlation of failed and successful authentication activity.
- Validation of Windows and Linux detection results.

**Workflow:** Log Analysis → Detection Development → Attack Simulation → Positive Testing → Negative Testing → Cross-Platform Validation.

## 2. Detection Environment

| Component | Configuration |
|---|---|
| SIEM | Splunk Cloud |
| Windows system | Windows 11 host |
| Windows host IP | `192.168.56.1` |
| Linux system | Ubuntu Server |
| Ubuntu hostname | `ubuntu-soc` |
| Ubuntu IP | `192.168.56.104` |
| Attacker system | Kali Linux |
| Kali IP | `192.168.56.101` |
| Windows authentication source | Windows Security Event Log |
| Linux authentication source | `/var/log/auth.log` |
| Primary Windows event | Event ID 4625 |
| Primary Linux event source | SSH authentication messages |

Both Windows and Linux authentication logs were forwarded to Splunk Cloud for centralized detection and investigation.

## 3. Cross-Platform Authentication Failure Detection

The first detection focused on identifying authentication failures across Windows and Linux systems.

### Windows authentication failures

Windows Event ID 4625 was used to identify unsuccessful logon attempts.

Relevant fields included:

- Target account.
- Source IP address.
- Logon type.
- Authentication package.
- Failure status and substatus.

### Linux authentication failures

Ubuntu SSH authentication failures were identified through `/var/log/auth.log`.

The following SPL extracts the attempted username and source IP address:

```spl
index=* host="ubuntu-soc" "Failed password"
| rex field=_raw "Failed password for (?:invalid user )?(?<Target_User>\S+) from (?<Source_IP>\d{1,3}(?:\.\d{1,3}){3})"
```

The extracted fields allow authentication failures to be grouped and investigated by account and source address.

## 4. Generalized Authentication Detection

A generalized authentication detection approach was developed to support analysis of authentication activity across different operating systems.

The detection approach considered:

- Authentication outcome.
- Source IP address.
- Target username.
- Event timestamp.
- Operating-system-specific log format.

Windows and Linux events have different field structures, so their raw event formats must be normalized before meaningful cross-platform correlation.

The objective was to make authentication monitoring consistent without assuming that Windows and Linux generate identical event fields.

## 5. Windows Password Spraying Detection

A controlled Windows authentication test was performed to evaluate password-spraying detection logic.

The observed Windows test activity contained:

- Four failed authentication events.
- Three distinct target accounts.
- One account with repeated failures.
- Approximately 55 seconds between the first and last observed failures.
- Kali Linux as the attack source.

### Windows password-spraying classification SPL

The following query implements the documented classification criteria: at least three failures across at least three distinct accounts within a five-minute time bucket.

```spl
index=main host="DESKTOP-5GCNF6M" EventCode=4625
| eval Source_IP=coalesce(IpAddress, Source_Network_Address)
| eval Target_Account=coalesce(TargetUserName, Account_Name)
| bin _time span=5m
| stats count AS Failed_Attempts
        dc(Target_Account) AS Unique_Accounts
        values(Target_Account) AS Target_Accounts
        by _time Source_IP
| eval Detection_Type=if(
    Failed_Attempts>=3 AND Unique_Accounts>=3,
    "Potential Password Spraying",
    if(Failed_Attempts>=3 AND Unique_Accounts=1,
       "Repeated Password Guessing",
       "Other Authentication Failures")
  )
| where Failed_Attempts>=3
| sort -_time
```

### Detection classification

| Condition | Classification |
|---|---|
| At least 3 failures across at least 3 accounts | Potential Password Spraying |
| At least 3 failures against 1 account | Repeated Password Guessing |
| Other activity | Other Authentication Failures |

The Windows test generated four failures across three accounts, meeting the documented password-spraying classification threshold.

### Negative test

A separate negative test generated three failed authentication attempts against one account.

This test checked whether the detection could distinguish repeated failures against a single account from activity involving multiple accounts.

A password-spraying detection must consider account diversity rather than relying only on the total number of failed logins.

![Windows password spraying detection](Screenshots/33_Windows_Password_Spraying_Detection.png)

![Password spraying negative test](Screenshots/34_Password_Spraying_Negative_Test.png)

## 6. Unified Authentication Attack Detection

A unified detection approach was developed to identify suspicious authentication patterns across Windows and Linux.

The detection logic considered:

- Multiple failed authentication attempts.
- Multiple targeted accounts.
- Common source IP addresses.
- Authentication activity within a defined time period.
- Differences between Windows and Linux event formats.

This approach supports investigation of both repeated password guessing and password-spraying patterns.

A high number of failed logins alone is not sufficient to classify an activity as password spraying. The number of distinct targeted accounts must also be considered.

## 7. Linux Unified Authentication Detection

Linux authentication activity was incorporated into the unified detection workflow using Ubuntu authentication logs.

The investigation considered:

- Failed SSH authentication.
- Successful SSH authentication.
- Target usernames.
- Source IP addresses.
- Event timestamps.

This allowed failed and successful SSH activity to be examined together rather than treating each authentication event independently.

## 8. Linux Password Spraying Detection

A controlled Linux authentication test was performed against the Ubuntu SSH service.

The observed password-spraying test produced:

- Three failed SSH authentication attempts.
- Three distinct target accounts.
- Kali Linux as the source system.
- All observed failures within approximately 46 seconds.

### Linux password-spraying classification SPL

The following query implements the same classification criteria using Linux SSH authentication records.

```spl
index=* host="ubuntu-soc" "Failed password"
| rex field=_raw "Failed password for (?:invalid user )?(?<Target_Account>\S+) from (?<Source_IP>\d{1,3}(?:\.\d{1,3}){3})"
| bin _time span=5m
| stats count AS Failed_Attempts
        dc(Target_Account) AS Unique_Accounts
        values(Target_Account) AS Target_Accounts
        by _time Source_IP
| eval Detection_Type=if(
    Failed_Attempts>=3 AND Unique_Accounts>=3,
    "Potential Password Spraying",
    if(Failed_Attempts>=3 AND Unique_Accounts=1,
       "Repeated Password Guessing",
       "Other Authentication Failures")
  )
| where Failed_Attempts>=3
| sort -_time
```

### Linux detection classification

The classification uses the same criteria as the Windows detection:

| Condition | Classification |
|---|---|
| At least 3 failures across at least 3 accounts | Potential Password Spraying |
| At least 3 failures against 1 account | Repeated Password Guessing |
| Other activity | Other Authentication Failures |

The Linux positive test generated three failures across three distinct accounts from Kali Linux.

### Negative test

A separate negative test generated three failed SSH authentication attempts against a single account.

This test checked whether repeated failures against one account would incorrectly be classified as password spraying.

![Linux password spraying detection](Screenshots/37_Linux_Password_Spraying_Detection.png)

![Linux password spraying negative test](Screenshots/38_Linux_Password_Spraying_Negative_Test.png)

## 9. Linux Successful SSH Authentication Monitoring

Successful SSH authentication was also monitored to establish visibility into legitimate authentication outcomes.

A successful SSH authentication was observed for:

| Field | Observed value |
|---|---|
| Target account | `soc-test` |
| Source system | Kali Linux |
| Source IP | `192.168.56.101` |
| Destination | Ubuntu Server |
| Destination IP | `192.168.56.104` |
| Authentication result | Accepted password |
| Timestamp | `11:01:53.194276 UTC` |
| Source port | `33018` |

Monitoring successful authentication alongside failed attempts provides additional context for determining whether suspicious authentication activity was followed by a successful login.

## 10. Unified Windows and Linux Authentication Detection Validation

The unified authentication monitoring approach was validated using the available Windows and Linux authentication events.

The validation considered:

- Windows failed authentication events.
- Linux failed SSH authentication events.
- Linux successful SSH authentication events.
- Source IP addresses.
- Target accounts.
- Event timestamps.

The cross-platform authentication summary contained:

| Authentication category | Events |
|---|---:|
| Linux failed authentication | 6 |
| Linux successful authentication | 2 |
| Windows failed authentication | 4 |
| **Total** | **12** |

This summary represents the authentication events included in the cross-platform investigation summary, not the complete raw event volume.

![Unified Windows and Linux authentication validation](Screenshots/40_Unified_Windows_and_Linux_Authentication_Detection_Validation.png)

## 11. Linux Authentication Activity Summary

Linux authentication activity was summarized by account and authentication outcome.

The recorded account-level summary included:

| Account | Total events | Successful | Failed |
|---|---:|---:|---:|
| `soc-test` | 3 | 1 | 2 |
| `soc-test2` | 1 | 0 | 1 |
| `soc-test3` | 1 | 0 | 1 |
| **Total** | **5** | **1** | **4** |

This table represents the account-level summary for the selected authentication activity.

The broader cross-platform summary contains additional Linux authentication events, including activity examined during the standalone successful-login monitoring and failed-to-successful sequence investigations in Sections 9 and 12–13. These additional events account for the difference between the two summaries.

The two summaries therefore have different scopes and should not be treated as contradictory totals.

## 12. Linux Failed-to-Successful Authentication Detection

A further detection examined authentication sequences in which failed SSH attempts were followed by a successful login.

The purpose was to identify potentially suspicious authentication sequences that may require further investigation.

One observed sequence involved:

- Multiple failed SSH authentication attempts against `soc-test`.
- A subsequent successful SSH authentication.
- The same Kali Linux source address.
- The same target account.

The successful authentication occurred at approximately `11:33:44.401 UTC`.

The sequence was investigated using authentication timestamps, source IP, target username, and SSH session information.

A failed-to-successful sequence is a useful investigation indicator, but it does not independently prove that an account was compromised.

## 13. Linux Failed-to-Successful Authentication Sequence Investigation

The investigated sequence contained:

1. Failed SSH authentication attempts against `soc-test`.
2. A subsequent accepted password event.
3. The same source IP address, `192.168.56.101`.
4. SSH process ID `5204` associated with the observed successful authentication.
5. A session-open event following successful authentication.
6. A later session-disconnect and session-close sequence.

The account was also examined for privilege-related activity.

The investigation found:

- `soc-test` had UID `1001`.
- The account belonged to the `soc-test` and `users` groups.
- The account was not permitted to execute sudo commands.
- No matching sudo activity or privilege-escalation evidence was identified.

The observed authentication sequence warranted investigation, but the available evidence did not establish privilege escalation or confirmed account compromise.

![Linux failed-to-successful authentication sequence](Screenshots/44_Linux_Failed-to-Successful_Authentication_Sequence.png)

## 14. Detection Limitations

The following limitations were considered during detection development:

- Authentication failures can result from legitimate password-entry mistakes.
- A high failure count does not automatically establish malicious activity.
- Password spraying requires analysis of multiple targeted accounts.
- Fixed time buckets are not equivalent to continuously rolling time windows.
- Windows and Linux authentication events use different raw formats and field names.
- Successful authentication following failed attempts is suspicious in context but is not proof of compromise.
- Source IP addresses must be interpreted according to the lab network architecture.
- Detection thresholds require tuning to reduce false positives in production environments.

## 15. MITRE ATT&CK Mapping

The authentication detection activities map to the following MITRE ATT&CK techniques:

| Technique ID | Technique | Relevance |
|---|---|---|
| T1110 | Brute Force | Repeated authentication failures |
| T1110.001 | Password Guessing | Repeated password attempts against an account |
| T1110.003 | Password Spraying | Authentication attempts across multiple accounts |

These mappings describe the behaviours represented by the controlled lab tests. They do not independently establish that a real-world compromise occurred.

## 16. Screenshot Evidence Inventory

| No. | Screenshot / Evidence |
|---|---|
| 31 | Cross-Platform Authentication Failure Detection |
| 32 | Generalized Authentication Detection |
| 33 | Windows Password Spraying Detection |
| 34 | Password Spraying Negative Test |
| 35 | Unified Authentication Attack Detection |
| 36 | Linux Unified Authentication Detection |
| 37 | Linux Password Spraying Detection |
| 38 | Linux Password Spraying Negative Test |
| 39 | Linux Successful SSH Authentication Monitoring |
| 40 | Unified Windows and Linux Authentication Detection Validation |
| 41 | Linux Successful and Failed Authentication Monitoring |
| 42 | Linux Authentication Activity Summary |
| 43 | Linux Failed-to-Successful Authentication Detection |
| 44 | Linux Failed-to-Successful Authentication Sequence |

## 17. Conclusion

This section demonstrated the development and validation of authentication-based detections across Windows and Linux using Splunk Cloud.

The lab covered authentication-failure monitoring, password-spraying classification, positive and negative testing, successful SSH authentication monitoring, and failed-to-successful authentication correlation.

The results demonstrate how authentication telemetry from different operating systems can be analyzed together to identify suspicious activity and support SOC investigations.

The findings and detection limitations provide the foundation for the investigation timeline and final incident analysis documented in Section 05.
