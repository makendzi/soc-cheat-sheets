# Zeek Cheat Sheet

Practical commands for network monitoring, threat hunting and incident investigation.

## 1. Basic Commands

```bash
# Analyze a PCAP
zeek -r capture.pcap

# List generated logs
ls -lh *.log

# Inspect available fields
head -8 conn.log

# Extract selected fields
zeek-cut ts uid id.orig_h id.resp_h < conn.log

# Convert timestamps to readable UTC format
zeek-cut -u ts uid id.orig_h id.resp_h < conn.log
```

Run Zeek in a separate investigation directory to avoid overwriting existing logs.

## 2. Essential Log Sources

| Log | Purpose |
|---|---|
| `conn.log` | Connections, traffic volume, scanning, beaconing |
| `dns.log` | DNS queries, responses and resolved IPs |
| `http.log` | HTTP methods, URLs, headers and status codes |
| `ssl.log` | TLS versions, SNI and certificate references |
| `files.log` | File metadata, MIME types and available hashes |
| `x509.log` | Certificate information |
| `notice.log` | Security notices |
| `weird.log` | Unexpected protocol behavior |

## 3. Connection Analysis - conn.log

### Important Fields

| Field | Meaning |
|---|---|
| `ts` | Connection start timestamp |
| `uid` | Unique connection identifier |
| `id.orig_h` | Originator IP |
| `id.resp_h` | Responder IP |
| `id.resp_p` | Responder port |
| `proto` | Transport protocol |
| `service` | Detected application protocol |
| `duration` | Connection duration |
| `orig_bytes` | Originator payload bytes |
| `resp_bytes` | Responder payload bytes |
| `conn_state` | Connection state |
| `missed_bytes` | Missing content bytes |

### Connection States

| State | Meaning |
|---|---|
| `S0` | Connection attempt, no reply |
| `S1` | Established, termination not observed |
| `SF` | Normal establishment and termination |
| `REJ` | Connection rejected |
| `RSTO` | Established connection aborted by originator |
| `RSTR` | Established connection aborted by responder |
| `OTH` | No SYN observed; partial connection |

Connection states provide context, not definitive evidence of malicious activity.

### Identify Frequent Connections

```bash
zeek-cut id.orig_h id.resp_h id.resp_p < conn.log \
  | sort | uniq -c | sort -nr | head -20
```

Investigate repeated connections for timing regularity, consistent byte counts and legitimate application behavior.

### Identify Largest Transfers

```bash
zeek-cut id.orig_h id.resp_h orig_bytes resp_bytes < conn.log \
  | sort -k3,3nr | head -20
```

Large originator byte counts may indicate uploads or exfiltration. Confirm the connection direction and business purpose.

### Identify Unanswered Connection Attempts

```bash
zeek-cut id.orig_h id.resp_h id.resp_p conn_state < conn.log \
  | awk '$4=="S0"' \
  | head -20
```

Repeated unanswered connections to multiple destinations may indicate scanning, but can also result from filtering or incomplete captures.

## 4. DNS Analysis - dns.log

### Inspect DNS Activity

```bash
zeek-cut -u ts id.orig_h query qtype_name rcode_name answers < dns.log
```

### Identify Long DNS Queries

```bash
zeek-cut id.orig_h query < dns.log \
  | awk 'length($2)>60'
```

### Identify Failed DNS Resolutions

```bash
zeek-cut id.orig_h query rcode_name < dns.log \
  | awk '$3=="NXDOMAIN"'
```

### DNS Tunneling Indicators

- Unusually long or high-entropy subdomains.
- Repeated queries to the same parent domain.
- Unusual query frequency.
- Unexpected TXT record activity.
- Abnormal DNS traffic volume.

Compare against legitimate DNSSEC, CDN and application behavior. Query length alone does not confirm tunneling.

## 5. HTTP Analysis - http.log

```bash
zeek-cut -u ts uid id.orig_h id.resp_h method host uri \
  status_code user_agent < http.log
```

Important investigation fields:

| Field | Purpose |
|---|---|
| `method` | Request method |
| `host` | Requested hostname |
| `uri` | Requested resource |
| `user_agent` | Client application information |
| `request_body_len` | Request body size |
| `response_body_len` | Response body size |
| `status_code` | Server response status |

Investigate unusual POST requests, repeated URIs, unexpected User-Agents and large request bodies.

HTTP metadata availability depends on protocol visibility and encryption.

## 6. TLS Analysis - ssl.log

```bash
zeek-cut -u ts uid id.orig_h id.resp_h version \
  server_name validation_status < ssl.log
```

Review:

- Unexpected or missing SNI.
- Certificate validation failures, when validation is enabled.
- Unusual TLS versions.
- Repeated connections to the same destination.
- JA3/JA4 fingerprints, when supported by installed packages.

Missing SNI and certificate anomalies are investigation leads, not proof of compromise.

## 7. File Analysis - files.log

```bash
# Inspect file metadata
zeek-cut fuid source mime_type filename total_bytes < files.log

# Inspect SHA-256 hashes, if available
zeek-cut fuid filename sha256 < files.log
```

Compare filenames and extensions against detected MIME types.

File hashes, filenames and extracted content may be unavailable depending on Zeek configuration, protocol support and capture completeness.

Never execute extracted suspicious files on an investigation workstation.

## 8. Cross-Log Correlation

Use the connection `uid` to correlate related records across:

`conn.log → dns.log / http.log / ssl.log`

For file-related evidence, use `files.log` fields such as `conn_uids` and `fuid`.

DNS resolution and subsequent application connections often have different UIDs. Correlate them using timestamps, originator IPs, domains and resolved addresses.

## 9. Threat Hunting Reference

| Threat | Primary Log | What to Investigate |
|---|---|---|
| C2 Beaconing | `conn.log` | Regular intervals, consistent sizes |
| DNS Tunneling | `dns.log` | Long queries, entropy, frequency |
| Exfiltration | `conn.log`, `http.log` | Abnormal outbound transfers |
| Network Scanning | `conn.log` | Many destinations or ports, failed connections |
| Lateral Movement | `conn.log` | Unexpected internal administrative traffic |
| Malware Transfer | `http.log`, `files.log` | Suspicious file metadata and hashes |
| Encrypted C2 | `conn.log`, `ssl.log` | Connection patterns and TLS metadata |

## 10. Investigation Checklist

- [ ] Identify suspicious connections in `conn.log`.
- [ ] Review historical activity and connection characteristics.
- [ ] Correlate DNS, HTTP and TLS metadata.
- [ ] Inspect associated file records.
- [ ] Validate indicators against threat intelligence.
- [ ] Correlate with endpoint and authentication logs.
- [ ] Document timestamps, UIDs, evidence and limitations.
- [ ] Determine scope and escalate when appropriate.

## 11. Common Mistakes

- Treating every frequent connection as beaconing.
- Treating every large transfer as exfiltration.
- Assuming the connection originator is always an internal host.
- Ignoring missing packets and incomplete captures.
- Assuming Zeek automatically extracts and hashes every file.
- Treating the absence of a Zeek notice as proof of safety.
- Ignoring legitimate traffic baselines.

## References

- Zeek Documentation.
- TryHackMe - Network Monitoring with Zeek.
