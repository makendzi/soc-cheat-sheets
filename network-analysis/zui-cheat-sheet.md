# Zui Threat Hunting Cheat Sheet

Practical Zed queries for network traffic analysis and threat hunting using Zeek logs.

## 1. Essential Syntax

| Syntax | Purpose |
|---|---|
| `==` | Exact match |
| `!=` | Not equal |
| `and`, `or`, `not` | Logical operators |
| `cut` | Select fields |
| `sort` | Ascending sort |
| `sort -r` | Descending sort |
| `head 20` | Return first 20 results |
| `count()` | Count records |
| `sum()` | Calculate total |
| `len()` | Calculate length |
| `grep()` | Search for a pattern |
| `cidr_match()` | Match an IP against a subnet |
| `\|` | Pass results to the next operation |

## 2. Dataset Overview

Identify available log types:

```zed
count() by _path | sort -r count
```

Filter by log type:

```zed
_path == "conn"
```

Select relevant fields:

```zed
_path == "conn"
| cut ts, uid, id.orig_h, id.resp_h, id.resp_p, duration
```

## 3. Filtering

### Filter by IP Address

```zed
_path == "conn"
| id.orig_h == 192.0.2.10
```

### Filter by Destination Port

```zed
_path == "conn"
| id.resp_p == 443
```

### Filter by Subnet

```zed
_path == "conn"
| cidr_match(10.0.0.0/8, id.orig_h)
```

### Search for a Domain

```zed
_path == "dns"
| query == "example.com"
```

### Partial Domain Match

```zed
_path == "dns"
| grep("example", query)
```

## 4. Aggregation and Sorting

### Most Frequent Connections

```zed
_path == "conn"
| count() by id.orig_h, id.resp_h, id.resp_p
| sort -r count
| head 20
```

### Longest Connections

```zed
_path == "conn"
| sort -r duration
| head 20
```

### Traffic Volume by Source

```zed
_path == "conn"
| outbound:=sum(orig_bytes), inbound:=sum(resp_bytes) by id.orig_h
| sort -r outbound
```

Compare connection frequency, duration and traffic volume against legitimate activity.

## 5. Cross-Log Pivoting

Find the connection UID in `conn` records:

```zed
_path == "conn"
| id.resp_h == 198.51.100.20
| cut ts, uid, id.orig_h, id.resp_h
```

Search for the same UID across imported logs:

```zed
uid == "<CONNECTION_UID>"
```

| Log Type | Evidence |
|---|---|
| `conn` | Connection characteristics |
| `dns` | Domain resolution |
| `http` | Application requests |
| `ssl` | TLS metadata |
| `files` | File metadata and available hashes |

File records may require correlation through `conn_uids` rather than `uid`.

DNS resolution may have a different UID from the subsequent application connection.

## 6. Threat Hunting Reference

| Threat | Log | Investigation Focus |
|---|---|---|
| C2 Beaconing | `conn`, `ssl` | Regular intervals, consistent byte counts |
| Exfiltration | `conn`, `http`, `files` | Abnormal outbound volume and transferred files |
| DNS Tunneling | `dns` | Long queries, entropy and frequency |
| Network Scanning | `conn` | Multiple destinations, ports and unanswered connections |
| Lateral Movement | `conn` | Unexpected internal administrative connections |
| Encrypted C2 | `conn`, `ssl` | Traffic patterns and TLS metadata |

### Administrative Ports

| Port | Service |
|---|---|
| 22 | SSH |
| 135 | RPC |
| 389 | LDAP |
| 445 | SMB |
| 3389 | RDP |
| 5985 / 5986 | WinRM |

Port numbers indicate possible services, not confirmed application protocols.

## 7. Investigation Workflow

1. Identify available log types.
2. Filter relevant hosts and time ranges.
3. Aggregate connections to identify anomalies.
4. Examine timestamps, duration and byte counts.
5. Pivot across logs using connection identifiers.
6. Correlate findings with endpoint telemetry.
7. Validate against legitimate business activity.
8. Document evidence, scope and visibility limitations.

## 8. Common Mistakes

- Treating frequent connections as confirmed beaconing.
- Assuming large outbound transfers prove exfiltration.
- Ignoring legitimate administrative traffic.
- Assuming every related event shares the same UID.
- Ignoring missing fields and incomplete captures.
- Treating suspicious indicators as confirmed compromise.

## References

- Zui / Zed Documentation.
- Zeek Documentation.
- TryHackMe - Threat Hunting with Zui.
