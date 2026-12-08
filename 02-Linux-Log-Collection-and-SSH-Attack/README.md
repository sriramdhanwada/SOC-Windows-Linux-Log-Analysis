# Section 02 — Linux Log Collection and SSH Attack

## Overview

This section demonstrates Linux authentication log collection using Splunk Universal Forwarder and Splunk Cloud. It covers controlled SSH password-attack simulation from Kali Linux, authentication-event analysis, field extraction, brute-force detection, negative testing, and sourcetype troubleshooting.

The workflow follows:

**Log Configuration → Log Forwarding → SSH Attack Simulation → Detection Engineering → Validation**

## Lab Environment

| Component | Configuration |
|---|---|
| Attacker | Kali Linux |
| Attacker IP | `192.168.56.101` |
| Target | Ubuntu Server |
| Ubuntu hostname | `ubuntu-soc` |
| Ubuntu IP | `192.168.56.104` |
| Authentication log | `/var/log/auth.log` |
| Log forwarder | Splunk Universal Forwarder |
| Forwarder directory | `/opt/splunkforwarder` |
| Forwarder service account | `splunkfwd` |
| SIEM | Splunk Cloud |
| Corrected sourcetype | `linux_secure` |

## 1. Ubuntu Authentication Log Verification

Ubuntu authentication activity is recorded in:

`/var/log/auth.log`

The file was verified to ensure authentication events could be collected.

The log file permissions were:

- Owner: `syslog`
- Group: `adm`
- Permissions: `-rw-r-----`

The `splunkfwd` service account was added to the `adm` group to provide the required log-reading access.

**Evidence:** Screenshot 11 — Ubuntu auth.log file verification.

## 2. SSH Authentication Log Monitoring

SSH authentication events were examined in Ubuntu's authentication log.

The investigation focused on:

- Failed SSH password attempts.
- Successful SSH authentication.
- Invalid-user authentication attempts.
- Source IP addresses and targeted usernames.

**Evidence:** Screenshot 12 — Ubuntu SSH authentication logs.

## 3. Splunk Linux Failed-Login Field Extraction

Linux SSH authentication events were searched in Splunk Cloud.

Field extraction was used to identify the targeted username and source IP address from raw authentication events.

**Evidence:** Screenshot 13 — Splunk Linux failed-login field extraction.

## 4. Splunk Cloud Log Ingestion Validation

Ubuntu authentication events were verified in Splunk Cloud to confirm that Linux logs were reaching the SIEM.

**Evidence:** Screenshot 14 — Splunk Cloud Ubuntu SSH failed-login events.

## 5. Manual SSH Attack Simulation

Kali Linux was used as the controlled test source to generate SSH authentication failures against the Ubuntu Server.

The SSH connection was initiated manually from Kali:

```bash
ssh soc-test@192.168.56.104
```

During repeated connection attempts, incorrect passwords were deliberately entered to generate failed-authentication events.

Ubuntu recorded these authentication attempts in `/var/log/auth.log`, allowing the resulting events to be investigated in Splunk Cloud.

This was a manual test rather than an automated Hydra-based attack.

**Evidence:**

- Screenshot 15 — Kali SSH attack-source verification.
- Screenshot 16 — Splunk Cloud Kali SSH failed-login events.

## 6. SSH Failed-Login Field Extraction

The following SPL extracts the username and source IP address from SSH failed-password events:

```spl
index=* host="ubuntu-soc" "Failed password"
| rex field=_raw "Failed password for (?:invalid user )?(?<Target_User>\S+) from (?<Source_IP>\d{1,3}(?:\.\d{1,3}){3})"
```

### Extracted fields

| Field | Purpose |
|---|---|
| `Target_User` | Username targeted by the failed authentication attempt |
| `Source_IP` | IP address originating the attempt |

These extracted fields support source-based correlation and authentication-event investigation.

**Evidence:** Screenshot 17 — SSH failed-login field extraction.

### Field extraction evidence

![SSH failed-login field extraction](Screenshots/17_SSH_Failed_Login_Field_Extraction.png)

## 7. SSH Brute-Force Detection

A detection search was developed to identify repeated SSH authentication failures from the same source IP within a five-minute time bucket.

```spl
index=* host="ubuntu-soc" "Failed password"
| rex field=_raw "Failed password for (?:invalid user )?(?<Target_User>\S+) from (?<Source_IP>\d{1,3}(?:\.\d{1,3}){3})"
| bin _time span=5m
| stats count AS Failed_Attempts values(Target_User) AS Target_Users by _time Source_IP
| where Failed_Attempts >= 3
| sort -_time
```

### Detection logic

1. Searches for failed SSH password events.
2. Extracts the target username and source IP.
3. Groups events into five-minute time buckets.
4. Counts failed attempts for each source IP.
5. Returns groups containing at least three failures.

### Important detection limitation

`bin _time span=5m` creates fixed five-minute time buckets. It does not implement a continuously rolling five-minute window. Attempts falling on opposite sides of a bucket boundary may not be counted together.

Also, this search identifies repeated authentication failures from a source IP. It does not independently establish whether the activity is brute force or password spraying.

**Evidence:** Screenshot 18 — SSH brute-force detection.

### Detection evidence

![SSH brute-force detection](Screenshots/18_SSH_Brute_Force_Detection.png)

## 8. Negative Test

A negative test was performed to evaluate the detection logic against authentication activity that should not be classified as password spraying.

The test distinguished repeated failures against one account from failures distributed across multiple accounts.

This is important because:

- **Brute force:** Repeated password guesses against an individual account.
- **Password spraying:** A common password or a small set of passwords is tested across multiple accounts.

Repeated failures against one account do not, by themselves, demonstrate password spraying.

The negative test helps assess whether the detection logic identifies the intended authentication pattern rather than treating every series of failed logins as password spraying.

**Evidence:** Screenshot 19 — SSH brute-force negative test.

## 9. Sourcetype Correction

During log collection and analysis, a Linux sourcetype configuration issue was identified and corrected.

The incorrect value was:

`linuc_secure`

The corrected value was:

`linux_secure`

The corrected sourcetype was subsequently verified in Splunk Cloud.

Correct sourcetype identification is important because it supports consistent source classification, event analysis, and field extraction.

**Evidence:** Screenshot 20 — Corrected Linux sourcetype verification.

### Sourcetype verification evidence

![Corrected Linux sourcetype verification](Screenshots/20_Corrected_Linux_Sourcetype_Verification.png)

## 10. Evidence Gallery

All evidence for this section is maintained in the `Screenshots` directory.

| Screenshot | Filename | Description |
|---|---|---|
| 11 | `11_Ubuntu_auth.log_file_verification.png` | Ubuntu authentication log file verification |
| 12 | `12_Ubuntu_SSH_authentication_logs.png` | Ubuntu SSH authentication events |
| 13 | `13_Splunk_Linux_Failed_Login_Field_Extraction.png` | Splunk Linux failed-login field extraction |
| 14 | `14_Splunk_Cloud_Ubuntu_SSH_Failed_Login_Events.png` | Ubuntu SSH failed-login events in Splunk Cloud |
| 15 | `15_Kali_SSH_Attack_Source_Verification.png` | Kali SSH attack-source verification |
| 16 | `16_Splunk_Cloud_Kali_SSH_Failed_Login_Events.png` | Kali-originated SSH failures in Splunk Cloud |
| 17 | `17_SSH_Failed_Login_Field_Extraction.png` | SSH username and source IP extraction |
| 18 | `18_SSH_Brute_Force_Detection.png` | SSH brute-force detection |
| 19 | `19_SSH_Brute_Force_Negative_Test.png` | SSH detection negative test |
| 20 | `20_Corrected_Linux_Sourcetype_Verification.png` | Corrected Linux sourcetype verification |

## Key Skills Demonstrated

- Linux authentication log analysis.
- Splunk Universal Forwarder configuration.
- Splunk Cloud log ingestion validation.
- SSH authentication monitoring.
- Manual SSH attack simulation.
- SPL field extraction using `rex`.
- Repeated authentication-failure detection.
- Detection validation through negative testing.
- Sourcetype troubleshooting and correction.
- Differentiating brute-force activity from password spraying.

## Conclusion

This section demonstrates the collection and analysis of Ubuntu authentication logs in Splunk Cloud, followed by controlled SSH attack simulation and detection engineering.

It establishes a practical Linux authentication-monitoring workflow and provides the foundation for cross-platform detection and investigation in the subsequent sections.
