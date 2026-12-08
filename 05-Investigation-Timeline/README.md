# Section 05 — Investigation Timeline

## 1. Overview

This section documents the investigation and correlation of authentication activity observed across the Windows and Linux lab systems.

The investigation focused on:

- Reviewing a Linux account following suspicious SSH authentication activity.
- Checking whether the investigated Linux account had administrative privileges.
- Correlating Windows and Linux authentication events.
- Comparing the summarized authentication findings with the broader raw event counts.
- Assessing whether the observed activity provided evidence of successful compromise or privilege escalation.

The objective was to move beyond individual detection alerts and evaluate the activity in context.

## 2. Investigation Environment

| Component | Details |
|---|---|
| SIEM | Splunk Cloud |
| Attacker system | Kali Linux |
| Kali IP address | `192.168.56.101` |
| Linux target | Ubuntu Server |
| Ubuntu hostname | `ubuntu-soc` |
| Ubuntu IP address | `192.168.56.104` |
| Windows target | Windows 11 physical host |
| Windows IP address | `192.168.56.1` |
| Linux authentication log | `/var/log/auth.log` |
| Windows authentication source | Windows Security Event Log |
| Primary Windows event | Event ID `4625` |

The Windows system was the physical Windows 11 host connected to the VirtualBox Host-Only network, not a Windows virtual machine.

## 3. Linux SSH Authentication Investigation

The Linux investigation examined SSH authentication activity originating from the Kali system.

### 3.1 Password-Spraying Activity

The controlled Linux password-spraying simulation generated failed SSH authentication attempts against multiple accounts.

| Time (UTC) | Target Account | Result |
|---|---|---|
| 09:50:23.782 | `soc-test` | Failed authentication |
| 09:50:52.081 | `soc-test2` | Failed authentication |
| 09:51:09.016 | `soc-test3` | Failed authentication |

The three failures occurred within approximately 46 seconds and originated from the Kali system.

This pattern was consistent with a password-spraying test because multiple accounts were targeted from the same source.

### 3.2 Failed-to-Successful Authentication Sequence

A separate investigation examined a sequence in which failed SSH authentication attempts were followed by a successful login to `soc-test`.

The successful authentication was recorded at:

`11:33:44.401 UTC`

The events showed:

- Earlier failed authentication attempts against `soc-test`.
- A subsequent successful SSH authentication from the same Kali source.
- SSH session creation and session activity following authentication.
- Session disconnection and closure.

The sequence warranted investigation because successful authentication followed repeated failures. However, this sequence alone does not establish that the account was compromised.

## 4. Linux Account Privilege Investigation

After identifying the successful SSH authentication, the account's privileges were reviewed to determine whether the account had administrative access.

### 4.1 Account Information

The account review identified:

| Attribute | Result |
|---|---|
| Account | `soc-test` |
| UID | `1001` |
| Primary group | `soc-test` |
| Additional group | `users` |

### 4.2 Sudo Privilege Review

The account's sudo permissions were checked.

The result indicated that `soc-test` was not permitted to run sudo commands.

The investigation also found no matching sudo activity that would demonstrate privilege escalation during the reviewed activity.

### 4.3 Investigation Assessment

The evidence established that:

- The account successfully authenticated through SSH.
- The account did not have sudo permission.
- No matching sudo activity was identified.
- No evidence of privilege escalation was established.

The successful SSH login was therefore treated as an event requiring investigation, not as confirmed privilege escalation or confirmed compromise.

### Screenshot Evidence

![Linux SSH Account Privilege Investigation](Screenshots/45_Linux_SSH_Account_Privilege_Investigation.png)

## 5. Windows Authentication Investigation

The Windows investigation examined failed network authentication events generated during the controlled credential testing.

The main investigation identified four Windows Event ID `4625` events across three accounts.

| Account | Failed Attempts |
|---|---:|
| `SOC-Test-User` | 2 |
| `SOC-Test-User2` | 1 |
| `SOC-Test-User3` | 1 |
| **Total** | **4** |

The failures occurred within approximately 55 seconds and originated from the Kali system.

The observed events contained:

- Event ID `4625`
- Logon Type `3` — Network
- Source IP associated with the Kali system
- NTLM authentication information
- Status `0xC000006D`
- Substatus `0xC000006A`

The main investigation did not identify a matching successful network logon from the Kali source in the available data.

This finding is limited to the collected and reviewed events; it does not prove that no successful authentication occurred outside the available evidence.

## 6. Cross-Platform Authentication Investigation

The Windows and Linux findings were correlated to assess authentication activity across both operating systems.

The summarized investigation contained 12 authentication events.

| Platform | Failed Events | Successful Events | Total |
|---|---:|---:|---:|
| Linux | 6 | 2 | 8 |
| Windows | 4 | 0 | 4 |
| **Total** | **10** | **2** | **12** |

### Key Findings

**Linux**
- Multiple failed SSH authentication attempts were observed.
- Password-spraying activity targeted multiple accounts.
- Successful SSH authentication events were also identified.
- A failed-to-successful authentication sequence was investigated.
- The reviewed `soc-test` account did not have sudo privileges.

**Windows**
- Four failed network authentication events were identified.
- Three distinct accounts were targeted.
- The failures originated from the Kali system.
- No matching successful network logon from Kali was identified in the reviewed data.

### Overall Assessment

The combined evidence demonstrated authentication attack simulations and suspicious authentication patterns across both operating systems.

The Linux failed-to-successful sequence required additional investigation, but the account privilege review did not establish privilege escalation.

The available evidence did not establish a confirmed compromise of either target system.

### Screenshot Evidence

![Cross-Platform Authentication Investigation](Screenshots/46-cross%20platform%20authentication%20investigation.png)

## 7. Cross-Platform Raw Event Count

A separate raw event-count comparison was performed to examine the broader volume of collected events.

The recorded raw counts were:

| Platform | Raw Event Count |
|---|---:|
| Linux | 23 |
| Windows | 4 |
| **Total** | **27** |

These figures represent the broader raw event-count view and should not be interpreted as the same measurement as the 12-event authentication summary.

The 12-event summary specifically categorizes the authentication activity included in the investigation:

- 6 Linux failed authentication events.
- 2 Linux successful authentication events.
- 4 Windows failed authentication events.

The raw count of 23 Linux events covers a broader set of collected Linux events than the eight Linux authentication events in the summarized comparison.

Therefore, the two totals have different scopes and should not be directly compared as though they represent identical event categories.

### Screenshot Evidence

![Cross-Platform Raw Event Count](Screenshots/47_Cross_Platform_Raw_Event_Count.png)

## 8. MITRE ATT&CK Mapping

The investigated activity aligns with the following MITRE ATT&CK techniques:

| Technique ID | Technique | Relevance |
|---|---|---|
| T1110 | Brute Force | Repeated authentication failures observed during controlled testing |
| T1110.001 | Password Guessing | Deliberately incorrect password attempts |
| T1110.003 | Password Spraying | Authentication attempts distributed across multiple accounts |

These mappings describe the behavior represented by the controlled lab simulations. They do not independently establish malicious activity or compromise.

## 9. Investigation Limitations

The following limitations apply to the findings:

1. **Controlled lab activity:** The authentication attempts were generated as part of controlled security testing.
2. **Event collection scope:** Conclusions are limited to events collected and available in Splunk Cloud during the investigation.
3. **Authentication correlation:** A failed-to-successful login sequence is suspicious but is not sufficient by itself to prove account compromise.
4. **Privilege escalation:** The reviewed Linux account lacked sudo permission, and no matching sudo activity was identified. This does not rule out every possible form of privilege escalation.
5. **Different event-count scopes:** The 12-event authentication summary and 27-event raw count represent different event groupings.
6. **Windows successful authentication:** No matching successful network logon from Kali was identified in the reviewed Windows evidence; this is not proof that no successful authentication occurred elsewhere or outside the review period.

## 10. Conclusion

This investigation correlated Windows and Linux authentication activity and examined the security implications of the observed events.

The Linux investigation identified password-spraying behavior, a subsequent successful SSH authentication, and a failed-to-successful authentication sequence. The account privilege review found that `soc-test` did not have sudo permission and identified no evidence of privilege escalation.

The Windows investigation identified four failed network authentication events across three accounts, originating from the Kali system. No matching successful network logon from Kali was identified in the available evidence.

The cross-platform summary contained 12 categorized authentication events, while the broader raw event-count comparison contained 27 events. These figures represent different scopes of collected data.

Overall, the project demonstrated a workflow for correlating authentication events, investigating suspicious account activity, reviewing account privileges, and documenting findings across Windows and Linux systems.
