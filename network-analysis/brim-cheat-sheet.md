# Brim Cheat Sheet

Practical Zed queries for PCAP triage, Zeek log analysis and Suricata alert investigation in Brim (legacy Zui).

> Import the PCAP, select the correct dataset and time range, and run each query separately. IP addresses below are documentation examples; replace them with observed indicators. Analyze captured traffic only; do not contact suspicious infrastructure.

## 1. Query Basics

| Syntax | Purpose |
|---|---|
| `_path == "conn"` | Select a Zeek log type |
| `event_type == "alert"` | Select Suricata alerts |
| `==`, `!=` | Exact match / exclusion |
| `and`, `or`, `not` | Combine conditions |
| `cut field1, field2` | Keep selected fields |
| `count()` | Count matching records |
| `count() by field` | Group and count |
| `sort -r count` | Highest counts first |
| `sort \| uniq` | Remove duplicate records |
| `sort \| uniq -c` | Count duplicate records |
| `put total := a + b` | Create a calculated field |
| `head 10` | Keep the first 10 records |

**Important:** IP addresses and ports are not strings. Use `id.resp_h == 198.51.100.10` and `id.resp_p == 443` without quotation marks. Text fields such as `host` and `_path` require quotes for exact comparisons.

Filter before `cut` so the fields needed for filtering are still available.

## 2. Dataset Overview

```zed
count() by _path | sort -r count
```

| Zeek log | Investigation purpose |
|---|---|
| `conn` | Hosts, ports, duration, bytes and connection states |
| `dns` | Domains, responses and resolved IPs |
| `http` | Methods, hostnames, URIs and User-Agents |
| `ssl` | TLS metadata and visible SNI |
| `files` | File names, MIME types and available hashes |
| `dhcp` | Hostnames and network identity |
| `smb_files`, `smb_mapping`, `dce_rpc` | SMB activity and remote access evidence |
| `notice`, `signatures` | Zeek notices and signature matches |

## 3. Connection Analysis

### Filter and count connections to an IP and port

```zed
_path == "conn" | id.resp_h == 198.51.100.10 and id.resp_p == 443 | count()
```

Remove `count()` to inspect individual connections. To include either direction, filter on `id.orig_h` or `id.resp_h` as appropriate.

### Unique communicating hosts

```zed
_path == "conn" | cut id.orig_h, id.resp_h | sort | uniq
```

### Most frequent host pairs

```zed
_path == "conn" | count() by id.orig_h, id.resp_h | sort -r count
```

### Most active destination ports and services

```zed
_path == "conn" | count() by id.resp_p, service | sort -r count
```

### Exact number of unique destination IPs for one source

```zed
_path == "conn" | id.orig_h == 192.0.2.10 | cut id.resp_h | sort | uniq | count()
```

`count()` counts log records; it does not count distinct IPs automatically. A connection record is not necessarily a successful session.

### Longest connections

```zed
_path == "conn" | duration != null | sort -r duration | cut ts, uid, id, service, duration | head 20
```

### Largest transfers

```zed
_path == "conn" | orig_bytes != null and resp_bytes != null | put total_bytes := orig_bytes + resp_bytes | sort -r total_bytes | cut uid, id, orig_bytes, resp_bytes, total_bytes | head 20
```

For potential exfiltration, inspect originator bytes separately and verify which endpoint is internal. Large transfers and long sessions alone are not proof of compromise.

### Group destination networks

```zed
_path == "conn" | put net := network_of(id.resp_h, 24) | count() by net | sort -r count
```

This groups IPv4 addresses into /24 networks. The room's `network_of(ip)` example instead infers a classful IPv4 network. Neither method identifies the actual ASN or routing prefix.

## 4. DNS, HTTP and TLS

### Most frequently queried domains

```zed
_path == "dns" | count() by query | sort -r count
```

### Investigate a domain and its DNS answers

```zed
_path == "dns" | query == "example.com" | cut ts, uid, id.orig_h, query, qtype_name, rcode_name, answers
```

### HTTP requests and frequency

```zed
_path == "http" | cut id.orig_h, id.resp_h, id.resp_p, method, host, uri | sort | uniq -c | sort -r count
```

With `uniq -c`, the original fields are nested under `value` (e.g. `value.uri`). `count() by ...` is often simpler for grouped results.

### TLS activity associated with a destination

```zed
_path == "ssl" | id.resp_h == 198.51.100.10 | cut ts, uid, id, server_name, version
```

Review recurring domains, unusual requests, connection timing and available TLS metadata. Port 443 does not guarantee HTTPS; encrypted payloads may be unavailable.

## 5. Files and Internal Network Activity

### Transferred files and available hashes

```zed
_path == "files" | filename != null | cut conn_uids, tx_hosts, rx_hosts, mime_type, filename, md5, sha1, sha256
```

Hash fields depend on Zeek configuration. Remove unavailable fields; to see all file records, use `_path == "files"` without the filename filter.

### Hostnames and domains

```zed
_path == "dhcp" | cut host_name, domain | sort | uniq
```

### SMB and RPC activity

```zed
_path == "smb_files" or _path == "smb_mapping" or _path == "dce_rpc"
```

Inspect file paths, shares, hosts and timestamps for unexpected access. Correlate with authentication and endpoint logs before concluding lateral movement.

## 6. Suricata and Zeek Alerts

### All detection sources

```zed
event_type == "alert" or _path == "notice" or _path == "signatures"
```

### Suricata alerts by severity and category

```zed
event_type == "alert" | count() by alert.severity, alert.category | sort -r count
```

### Most common alert signatures

```zed
event_type == "alert" | count() by alert.signature | sort -r count
```

### Alert categories for each host pair

```zed
event_type == "alert" | alerts := union(alert.category) by src_ip, dest_ip
```

### Available MITRE ATT&CK metadata

```zed
event_type == "alert" | cut alert.category, alert.metadata.mitre_technique_name, alert.metadata.mitre_technique_id, alert.metadata.mitre_tactic_name | sort | uniq
```

Metadata may be absent. Alerts are investigation leads, not proof; a higher alert count does not mean greater severity.

## 7. Cross-Log Pivoting and Packet Evidence

```zed
_path == "conn" | id.resp_h == 198.51.100.10 | cut ts, uid, id
```

Copy a relevant connection UID and search across Zeek logs:

```zed
uid == "REPLACE_WITH_UID"
```

- Use `conn_uids` and `fuid` for file-related evidence. DNS and later application connections may have different UIDs.
- Correlate Suricata and Zeek by timestamp, IP addresses, ports and protocol; their native IDs are not necessarily interchangeable.
- Select a relevant connection and use **Packets** (when available) to inspect its captured packets in Wireshark. Preserve the original PCAP.

## 8. Threat Hunting Workflow

| Scenario | Investigation sequence |
|---|---|
| Malware C2 | Frequent connections → port/service → DNS/HTTP/TLS → timing and byte consistency → alerts → packet evidence |
| Cryptomining | Host pairs → long sessions and transfer totals → domains/services → Suricata signatures → endpoint process and CPU evidence |
| Possible exfiltration | Large originator transfers → direction and baseline → file/HTTP evidence → endpoint correlation |

For each finding, document timestamps, hosts, ports, UID, relevant signatures and evidence limitations. Compare suspicious patterns against legitimate application behavior.

## References

- [TryHackMe — Brim](https://tryhackme.com/room/brim)
- [Zed language reference](https://zed.brimdata.io/docs/language/overview)
- [Zed uniq operator](https://zed.brimdata.io/docs/language/operators/uniq)
- [Zed network_of function](https://zed.brimdata.io/docs/v1.7.0/language/functions/network_of)

Based on the Brim room notes (pp. 1–5). Queries use legacy Brim/Zed syntax; field names and available operators can vary by version and imported data. Not runtime-tested in the lab.
