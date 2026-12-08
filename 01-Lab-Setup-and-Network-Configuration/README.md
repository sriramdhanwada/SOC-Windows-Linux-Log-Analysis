# 01 — Lab Setup and Network Configuration

## Overview

This section documents the SOC lab environment built using Oracle VirtualBox, Kali Linux, Ubuntu Server, and a Windows 11 host.

The objective was to establish network connectivity between the lab systems, configure Splunk Universal Forwarders, and verify that Linux and Windows logs were successfully delivered to Splunk Cloud.

The lab provides the infrastructure for controlled authentication attack simulations, security event collection, detection engineering, and incident investigation.

## 1. Lab Architecture

The environment consists of three systems:

| System | Role | Operating System | IP Address |
|---|---|---|---|
| Kali Linux | Attacker / Testing Machine | Kali Linux | `192.168.56.101` |
| Ubuntu Server | Linux Target / Log Source | Ubuntu Server | `192.168.56.104` |
| Windows Host | Windows Target / Log Source | Windows 11 | `192.168.56.1` |

**Important:** Windows 11 runs directly on the physical host machine. It is not a VirtualBox guest VM. Its Host-Only network interface provides connectivity with the virtual machines.

### Network Architecture

The lab uses a VirtualBox Host-Only network:

- Network: `192.168.56.0/24`
- Kali Linux: `192.168.56.101`
- Ubuntu Server: `192.168.56.104`
- Windows 11 Host: `192.168.56.1`

Ubuntu also has a NAT interface for external network connectivity.

| Ubuntu Interface | Network Mode | IP Address |
|---|---|---|
| `enp0s3` | NAT | `10.0.2.15/24` |
| `enp0s8` | Host-Only | `192.168.56.104/24` |

### Lab Architecture Evidence

![VirtualBox Lab Architecture](Screenshots/01_Lab_Architecture_VirtualBox.png)

## 2. Network Configuration

Network configuration was verified on all three systems using their respective command-line utilities.

### Kali Linux

Commands used:

```bash
ip -br addr
ip route
```

Verified configuration:

- Interface: `eth0`
- IP address: `192.168.56.101/24`
- Network: `192.168.56.0/24`

![Kali Network Configuration](Screenshots/02_Kali_Network_Configuration.png)

### Ubuntu Server

Commands used:

```bash
ip -br addr
ip route
```

Verified configuration:

- `enp0s3`: `10.0.2.15/24` — NAT
- `enp0s8`: `192.168.56.104/24` — Host-Only
- Default route: via `10.0.2.2` through `enp0s3`

![Ubuntu Network Configuration](Screenshots/03_Ubuntu_Network_Configuration.png)

### Windows 11 Host

Commands used:

```powershell
ipconfig
route print -4
```

Verified Host-Only IP address:

`192.168.56.1`

![Windows Network Configuration](Screenshots/04_Windows_Network_Configuration.png)

## 3. Network Connectivity Verification

Connectivity was tested between all three systems using ICMP ping.

### Test 1: Kali Linux to Ubuntu Server

Command:

```bash
ping -c 4 192.168.56.104
```

Result:

- Packets transmitted: 4
- Packets received: 4
- Packet loss: 0%
- Average latency: 2.660 ms

![Kali to Ubuntu Connectivity](Screenshots/05_Kali_to_Ubuntu_Connectivity.png)

### Test 2: Kali Linux to Windows 11

Command:

```bash
ping -c 4 192.168.56.1
```

Result:

- Packets transmitted: 4
- Packets received: 4
- Packet loss: 0%
- Average latency: 2.284 ms

![Kali to Windows Connectivity](Screenshots/06_Kali_to_Windows_Connectivity.png)

### Test 3: Ubuntu Server to Windows 11

Command:

```bash
ping -c 4 192.168.56.1
```

Result:

- Packets transmitted: 4
- Packets received: 4
- Packet loss: 0%

![Ubuntu to Windows Connectivity](Screenshots/07_Ubuntu_to_Windows_Connectivity.png)

### Connectivity Summary

| Source | Destination | Result |
|---|---|---|
| Kali Linux | Ubuntu Server | Successful |
| Kali Linux | Windows 11 | Successful |
| Ubuntu Server | Windows 11 | Successful |

All three connectivity tests completed successfully with zero packet loss.

## 4. Ubuntu Universal Forwarder Configuration

Splunk Universal Forwarder was installed on Ubuntu Server to collect authentication-related logs and forward them to Splunk Cloud.

### Monitored Log Source

Configuration file:

```text
/opt/splunkforwarder/etc/system/local/inputs.conf
```

Verified configuration:

```ini
[monitor:///var/log/auth.log]
disabled = 0
index = main
sourcetype = linux_secure
```

This configuration monitors:

`/var/log/auth.log`

The collected events are assigned:

- Index: `main`
- Sourcetype: `linux_secure`

### Splunk Cloud Forwarding Configuration

Configuration file:

```text
/opt/splunkforwarder/etc/system/local/outputs.conf
```

The forwarding group is referenced through:

```ini
[tcpout]
defaultGroup = splunkcloud_20261126_b76e924c7145bfa6c059f4bb9c607d62
```

The corresponding Splunk Cloud application configuration defines the forwarding destination:

```ini
[tcpout:splunkcloud_20261126_b76e924c7145bfa6c059f4bb9c607d62]
server = inputs.prd-p-f5p7e.splunkcloud.com:9997
```

Forwarding details:

| Parameter | Configuration |
|---|---|
| Destination | Splunk Cloud |
| Receiving hostname | `inputs.prd-p-f5p7e.splunkcloud.com` |
| Receiving port | `9997` |
| Transport | SSL |
| Forwarding status | Active |

### Forwarding Status Verification

Command:

```bash
sudo /opt/splunkforwarder/bin/splunk list forward-server
```

Verified output:

```text
Active forwards:
    inputs.prd-p-f5p7e.splunkcloud.com:9997 (ssl)

Configured but inactive forwards:
    None
```

This confirms that the Ubuntu Universal Forwarder has an active SSL forwarding connection to Splunk Cloud.

![Ubuntu Splunk Cloud Forwarding Status](Screenshots/08_Ubuntu_Splunk_Cloud_Forwarding_Status.png)

## 5. Ubuntu Log Ingestion Verification

After verifying the forwarding connection, actual event ingestion was checked in Splunk Cloud.

Search query:

```spl
index=main host="ubuntu-soc" sourcetype="linux_secure"
| head 20
```

The search returned events from:

- Host: `ubuntu-soc`
- Source: `/var/log/auth.log`
- Sourcetype: `linux_secure`

Observed event types included:

- Sudo session opened and closed.
- Commands executed through sudo.
- CRON session activity.
- Authentication-related system activity.

This confirms that Ubuntu authentication log events were successfully received and searchable in Splunk Cloud.

![Ubuntu Log Ingestion](Screenshots/09_Splunk_Cloud_Ubuntu_Log_Ingestion.png)

## 6. Windows Log Ingestion Verification

Windows Security and System event ingestion was also verified in Splunk Cloud.

Search query:

```spl
index=* host="DESKTOP-5GCNF6M"
| stats count by index sourcetype source host
```

Time range: Last 24 hours.

### Observed Results

| Index | Sourcetype | Source | Host | Event Count |
|---|---|---|---|---:|
| `main` | `WinEventLog:Security` | `WinEventLog:Security` | `DESKTOP-5GCNF6M` | 35,247 |
| `main` | `WinEventLog:System` | `WinEventLog:System` | `DESKTOP-5GCNF6M` | 442 |

Total events returned: **35,689**

The results confirm that Windows Security and System events were successfully received and indexed in Splunk Cloud during the selected time range.

![Windows Log Ingestion](Screenshots/10_Splunk_Cloud_Windows_Log_Ingestion.png)

## 7. Final Verification Summary

| Component | Verification | Status |
|---|---|---|
| VirtualBox lab architecture | Systems and roles identified | Complete |
| Kali network configuration | IP and interface verified | Complete |
| Ubuntu network configuration | NAT and Host-Only interfaces verified | Complete |
| Windows network configuration | Host-Only IP verified | Complete |
| Kali to Ubuntu connectivity | ICMP successful | Complete |
| Kali to Windows connectivity | ICMP successful | Complete |
| Ubuntu to Windows connectivity | ICMP successful | Complete |
| Ubuntu Universal Forwarder | Active SSL forwarding connection | Complete |
| Ubuntu log ingestion | `linux_secure` events searchable | Complete |
| Windows log ingestion | Security and System events searchable | Complete |

## 8. Conclusion

The SOC lab infrastructure was successfully established and validated.

All three systems were verified on the VirtualBox Host-Only network, and connectivity tests completed without packet loss.

The Ubuntu Universal Forwarder established an active SSL connection to Splunk Cloud over TCP port `9997`. Ubuntu authentication logs were successfully ingested using the `linux_secure` sourcetype.

Windows Security and System events were also confirmed in Splunk Cloud, demonstrating successful log collection from the Windows 11 host.

With network connectivity and log ingestion verified, the lab infrastructure is ready to support the subsequent Linux and Windows authentication attack simulations, detection engineering, and cross-platform security investigations.
