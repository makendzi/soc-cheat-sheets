# Network Investigation Workflow

A practical SOC reference for investigating suspicious network activity.

## 1. Initial Triage

Collect the following information:

- Source and destination IP addresses.
- Destination port and transport protocol.
- Timestamp and connection duration.
- Bytes sent and received.
- Connection frequency.
- Hostname, user and asset criticality.
- Firewall action: allowed or blocked.

Determine whether the activity is expected for the affected asset.

## 2. IP Reputation & ASN Enrichment

| Destination Category | Analyst Action |
|---|---|
| CDN | Investigate behavior and originating process |
| Cloud Provider | Identify the application and business purpose |
| DNS Resolver | Verify whether the resolver is authorized |
| Tor Exit Node | Investigate and prioritize based on context |
| Bulletproof Hosting | Prioritize investigation and corroborate findings |
| Unknown | Enrich using additional intelligence sources |

**Enrichment tools:** VirusTotal, AbuseIPDB, GreyNoise, RDAP.

A reputable IP address does not guarantee legitimate activity.

## 3. Behavioral Analysis

| Indicator | Potential Threat |
|---|---|
| Regular connection intervals | C2 beaconing |
| Consistent packet or byte sizes | Automated communication |
| Unusual outbound data volume | Data exfiltration |
| Persistent off-hours activity | Automated malicious activity |
| One source contacting many hosts | Network scanning |
| Unexpected internal administrative connections | Lateral movement |
| Long or encoded DNS queries | DNS tunneling |
| Unexpected protocol on a common port | Protocol abuse |

Compare findings against historical activity, asset roles and legitimate applications.

## 4. Visibility Gaps

| Technology | Visibility Limitation | Investigation Approach |
|---|---|---|
| CDN | Shared infrastructure obscures destination identity | Endpoint attribution and behavioral analysis |
| QUIC | Encrypted traffic, commonly UDP/443 | Zeek, flow metadata and endpoint logs |
| DoH | DNS queries encrypted inside HTTPS | Resolver identification and endpoint telemetry |
| ECH | Conceals the inner TLS ClientHello, including SNI | Endpoint and connection metadata |
| TLS | Application payload encrypted | Certificates, fingerprints and traffic patterns |

### Important Checks

- UDP/443 alone does not confirm QUIC.
- Missing DNS records do not prove DoH usage.
- Missing SNI does not prove malicious activity.
- Encrypted traffic can still be investigated using metadata.

## 5. Log Source Selection

| Question | Log Source |
|---|---|
| Was the connection allowed? | Firewall |
| How much data was transferred? | NetFlow / Firewall |
| Which application protocol was used? | Zeek |
| Which domain was queried? | DNS logs |
| Which process initiated the connection? | Sysmon Event ID 3 / EDR |
| How was the process started? | Sysmon Event ID 1 / EDR |
| What was transmitted? | PCAP, when payload is visible |
| Has this activity occurred before? | SIEM |

## 6. Practical SPL Queries

Adapt indexes, sourcetypes and field names to your environment.

### Connection History

```spl
index=network src_ip="<SOURCE_IP>" dest_ip="<DEST_IP>"
| table _time src_ip dest_ip dest_port protocol bytes_out bytes_in
| sort 0 _time
```

### Most Frequent Connections

```spl
index=network
| stats count by src_ip dest_ip dest_port
| sort - count
```

High frequency alone does not confirm beaconing. Examine timing and consistency.

### Outbound Traffic Volume

```spl
index=network
| stats sum(bytes_out) AS outbound sum(bytes_in) AS inbound by src_ip dest_ip
| sort - outbound
```

Compare transfers against historical baselines and expected business activity.

### Historical Traffic Pattern

```spl
index=network src_ip="<SOURCE_IP>" dest_ip="<DEST_IP>"
| timechart span=1h count AS connections sum(bytes_out) AS outbound
```

### Process Attribution

```spl
index=windows EventID=3 DestinationIp="<DEST_IP>"
| stats count by Computer Image ProcessGuid DestinationPort
| sort - count
```

Correlate `ProcessGuid` with Sysmon Event ID 1 to identify the process command line and parent process.

### Potential QUIC Traffic

```spl
index=network protocol=udp dest_port=443
| stats count sum(bytes_out) AS outbound by src_ip dest_ip
| sort - outbound
```

Confirm the application protocol using additional telemetry.

## 7. Investigation Workflow

1. Validate the original alert.
2. Enrich the destination IP and ASN.
3. Review historical connection activity.
4. Identify abnormal behavioral patterns.
5. Confirm the connection using independent log sources.
6. Attribute network activity to an endpoint process.
7. Investigate DNS, TLS and application-layer evidence.
8. Analyze relevant packets if available.
9. Determine the scope and potential impact.
10. Document findings and escalate according to the playbook.

## 8. Before Escalation

- [ ] Source and destination identified.
- [ ] Destination reputation and context reviewed.
- [ ] Historical activity examined.
- [ ] Relevant process identified, if telemetry permits.
- [ ] Additional affected hosts investigated.
- [ ] Timeline and supporting evidence documented.
- [ ] Visibility limitations recorded.
- [ ] Confirmed facts separated from assumptions.
- [ ] Severity and recommended next actions documented.

## 9. Common Investigation Mistakes

- Trusting traffic solely because it uses reputable infrastructure.
- Treating IP reputation as definitive evidence.
- Ignoring endpoint telemetry.
- Confusing encryption with malicious activity.
- Treating missing logs as proof that an event did not occur.
- Confirming exfiltration based only on transfer size.
- Ignoring legitimate business activity and historical baselines.

## References

- TryHackMe - Traffic Analysis Pitfalls.
- MITRE ATT&CK - Command and Control, Discovery, Lateral Movement and Exfiltration.
