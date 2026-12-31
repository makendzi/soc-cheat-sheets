# TShark - Practical Network Investigation Cheat Sheet

A CLI reference for SOC analysts investigating PCAP/PCAPNG files. Examples use `capture.pcapng`; replace it with your evidence file. All investigation commands below operate on local captures unless explicitly marked as live capture.

## 1. Quick triage

```bash
capinfos capture.pcapng                         # Capture size, time range, packet count
tshark -n -r capture.pcapng -c 10              # Preview first 10 packets
tshark -n -r capture.pcapng -q -z io,phs        # Protocol hierarchy
tshark -n -r capture.pcapng -q -z endpoints,ip  # IPv4 endpoints
tshark -n -r capture.pcapng -q -z conv,tcp      # TCP conversations
```

Start with the capture overview, identify interesting endpoints and protocols, narrow the traffic, extract the required fields, then verify the relevant packets or streams.

### Essential options

| Option | Purpose |
| --- | --- |
| `-r FILE` | Read an existing capture |
| `-n` | Disable network name resolution (useful for passive analysis) |
| `-Y 'FILTER'` | Wireshark display filter |
| `-f 'FILTER'` | BPF capture filter for live capture |
| `-T fields -e FIELD` | Extract fields; repeat `-e` for each field |
| `-E header=y` | Include column headers |
| `-E separator=/t` | Tab-separated fields (default) |
| `-E occurrence=f` | First occurrence of each field in a packet |
| `-c N` | Stop after reading/capturing N packets, not N display-filter matches |
| `-V` / `-x` | Detailed protocol tree / hex and ASCII dump |
| `-w FILE` | Write packets to a capture file, not a text report |
| `-q -z STAT` | Suppress packet summaries and show statistics |
| `-D` / `-i IFACE` | List interfaces / select capture interface |
| `-v` / `-h` | Version / help |

## 2. Capture filters vs. display filters

Capture filters (`-f`) select traffic before dissection. Display filters (`-Y`) select decoded packets and support protocol fields. Use `-Y` when investigating a saved capture.

```bash
# Live capture on an authorized interface only; stop after 60 seconds
tshark -n -i eth0 -f 'tcp port 443 or udp port 53' -a duration:60 -w live.pcapng

# Offline display filter
tshark -n -r capture.pcapng -Y 'tcp.port == 443 or dns'
```

| Task | BPF capture filter | Display filter |
| --- | --- | --- |
| Either IP direction | `host 192.0.2.10` | `ip.addr == 192.0.2.10` |
| Source IP | `src host 192.0.2.10` | `ip.src == 192.0.2.10` |
| Destination subnet | `dst net 192.0.2.0/24` | `ip.dst == 192.0.2.0/24` |
| TCP destination port | `tcp dst port 443` | `tcp.dstport == 443` |
| DNS | `port 53` | `dns` |
| HTTP requests | - | `http.request` |

### Display filter operators

| Operator | Example |
| --- | --- |
| `==` | `http.response.code == 200` |
| `!=` | `http.response.code != 200` |
| `and`, `or`, `not` | `dns and not mdns` |
| `contains` (case-sensitive) | `http.user_agent contains "Nmap"` |
| `matches` (regex, case-insensitive by default) | `http.user_agent matches "nmap\|sqlmap"` |
| `>` / `<` | `frame.len > 1400` |

Use quotes for strings, not IP addresses or numeric ports. Use parentheses for mixed conditions. To exclude an address in either direction, prefer `not (ip.addr == 192.0.2.10)`.

## 3. Extract fields and count results

```bash
# Tab-separated output with headers
tshark -n -r capture.pcapng -Y 'http.request' -T fields \
   -e frame.number -e frame.time_epoch -e ip.src -e ip.dst \
   -e http.host -e http.request.uri -E header=y

# Count matching packets (no header)
tshark -n -r capture.pcapng -Y 'dns' -T fields -e frame.number | wc -l

# Unique destinations and frequency
tshark -n -r capture.pcapng -Y 'ip' -T fields -e ip.dst | awk NF | sort -u
tshark -n -r capture.pcapng -Y 'ip' -T fields -e ip.dst | awk NF | sort | uniq -c | sort -nr

# Count unique TCP streams to an IP and port, not packets
tshark -n -r capture.pcapng -Y 'ip.dst == 192.0.2.10 and tcp.dstport == 443' \
   -T fields -e tcp.stream | awk NF | sort -u | wc -l
```

| Shell pipeline | Purpose |
| --- | --- |
| `awk NF` | Remove empty/whitespace-only lines |
| `sort -u` | Distinct output rows |
| `sort` then `uniq -c` | Group identical rows and count occurrences |
| `sort -nr` | Largest numeric counts first |
| `grep -i 'text'` | Case-insensitive text search |
| `grep -v 'text'` | Exclude matching lines |
| `awk -F '\t' '$2 == "value"'` | Exact match in column 2 |
| `awk -F '\t' '$2 ~ /pattern/'` | Regex match in column 2 |
| `awk -F '\t' '$2 !~ /pattern/'` | Exclude regex match |
| `cut -f1` | Select first tab-separated column |
| `wc -l` | Count output lines |

**Counting rule:** packets, application requests, unique names and TCP streams are different quantities. Retransmissions and repeated DNS questions may inflate raw packet counts. `uniq` only removes adjacent duplicates; sort first. Do not include headers when counting.

## 4. Statistics - Wireshark features in the CLI

Use `tshark -n -r capture.pcapng -q -z STAT` with any of these statistics:

| STAT | Investigation use |
| --- | --- |
| `io,phs` | Protocol distribution |
| `io,stat,1` | Traffic volume per second |
| `plen,tree` | Packet length distribution |
| `endpoints,ip` / `endpoints,ipv6` | Hosts and traffic volume |
| `conv,ip` / `conv,tcp` / `conv,udp` | Conversations, bytes, packets, duration |
| `expert` | Protocol warnings and errors |
| `dns,tree` | DNS statistics |
| `http,tree` | HTTP methods and status codes |
| `http_req,tree` | HTTP request statistics |
| `http_srv,tree` | HTTP server statistics |

```bash
# Statistics for a particular protocol (statistic-specific filter)
tshark -n -r capture.pcapng -q -z io,phs,udp

# List supported statistics for your installed version
tshark -z help
```

Not all statistics obey `-Y` identically; use a statistic-specific filter where supported or create a filtered capture first.

## 5. DNS investigation

```bash
# DNS questions, types and clients (exclude responses)
tshark -n -r capture.pcapng -Y 'dns.flags.response == 0' -T fields \
   -e frame.time_epoch -e ip.src -e dns.id -e dns.qry.name -e dns.qry.type

# Most frequent queried names
tshark -n -r capture.pcapng -Y 'dns.flags.response == 0' -T fields -e dns.qry.name \
   | awk NF | sort | uniq -c | sort -nr

# Unique queried names (case-insensitive DNS names)
tshark -n -r capture.pcapng -Y 'dns.flags.response == 0' -T fields -e dns.qry.name \
   | awk NF | tr '[:upper:]' '[:lower:]' | sort -u | wc -l

# DNS answers: domain-to-IP pivot
tshark -n -r capture.pcapng -Y 'dns.flags.response == 1 and dns.a' -T fields \
   -e dns.qry.name -e dns.a -e dns.cname

# NXDOMAIN responses
tshark -n -r capture.pcapng -Y 'dns.flags.response == 1 and dns.flags.rcode == 3' \
   -T fields -e dns.qry.name | awk NF | sort | uniq -c | sort -nr
```

Common DNS types: A=1, CNAME=5, PTR=12, TXT=16, AAAA=28. Long or high-entropy labels, frequent unique subdomains and unusual TXT activity are hunting leads, not proof of tunneling. Multiple DNS questions or answers may appear in one packet.

## 6. HTTP, user agents and TLS

```bash
# Requests and destinations
tshark -n -r capture.pcapng -Y 'http.request' -T fields \
   -e ip.src -e ip.dst -e http.request.method -e http.host -e http.request.uri

# Rank user agents
tshark -n -r capture.pcapng -Y 'http.request' -T fields -e http.user_agent \
   | awk NF | sort | uniq -c | sort -nr

# Identify the HTTP hostname associated with Nmap requests in a capture
tshark -n -r capture.pcapng -Y 'http.user_agent contains "Nmap"' \
   -T fields -e http.host | awk NF | sort -u

# Status codes and server responses
tshark -n -r capture.pcapng -Y 'http.response' -T fields \
   -e frame.number -e tcp.stream -e http.response.code -e http.content_type

# TLS Client Hello server names (SNI)
tshark -n -r capture.pcapng -Y 'tls.handshake.type == 1' -T fields \
   -e ip.dst -e tls.handshake.extensions_server_name | sort -u

# DHCP hostnames
tshark -n -r capture.pcapng -T fields -e dhcp.option.hostname | awk NF | sort -u
```

User-Agent and HTTP Host are client-controlled. HTTPS normally hides HTTP paths and content; SNI is not always available (e.g. ECH). Older Wireshark versions may expose DHCP fields under `bootp.*`.

## 7. Streams and evidence export

```bash
# Find stream IDs for interesting HTTP traffic
tshark -n -r capture.pcapng -Y 'http.request and ip.addr == 192.0.2.10' \
   -T fields -e tcp.stream -e frame.number -e http.host

# Inspect one stream, then follow its reassembled text (stream IDs start at 0)
tshark -n -r capture.pcapng -Y 'tcp.stream == 0'
tshark -n -r capture.pcapng -q -z follow,tcp,ascii,0

# Save a subset for Wireshark; keep the original capture untouched
tshark -n -r capture.pcapng -Y 'tcp.stream == 0' -w stream-0.pcapng

# Export observed HTTP objects for offline analysis in an isolated lab
mkdir -p evidence-http
tshark -n -r capture.pcapng -q --export-objects http,evidence-http

# Hash a recovered evidence file without executing it
sha256sum evidence-http/sample.bin
```

Inspect streams only within the authorized investigation scope. Captured payloads can contain sensitive data. Never execute exported objects; incomplete captures may produce incomplete files. Review HTTP response status and content before claiming a successful download.

## 8. Troubleshooting and IOC handling

```bash
# Find the exact field names supported by this version
tshark -G fields | grep -i 'http.user_agent'
tshark -G fields | grep -i 'dhcp.*hostname'

# Inspect packet 42 in detail
tshark -n -r capture.pcapng -Y 'frame.number == 42' -V

# Save extracted fields as a CSV report
tshark -n -r capture.pcapng -Y 'http.request' -T fields \
   -e ip.src -e ip.dst -e http.host -E header=y -E separator=, -E quote=d > http.csv

# Defang domain names or IPv4 addresses for reporting (not for filtering)
printf '%s\n' 'example.com' | sed 's/\./[.]/g'
```

If a filter returns nothing, remove conditions one at a time, confirm the protocol exists in `io,phs`, and check field names. Check timestamps/time zones, capture loss and encryption before drawing conclusions. Use passive reputation sources for suspicious indicators; do not contact them directly.

## Investigation checklist

- [ ] Record capture metadata and preserve the original.
- [ ] Review protocols, endpoints and conversations.
- [ ] Filter suspicious hosts, ports and time windows.
- [ ] Extract DNS, HTTP or TLS fields and count the correct entity.
- [ ] Correlate by IP, timestamp, frame number and stream ID.
- [ ] Validate findings with packet details; distinguish observations from hypotheses.
- [ ] Record defanged IOCs, supporting evidence and limitations.

## References

- [TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html)
- [Wireshark display filter syntax](https://www.wireshark.org/docs/man-pages/wireshark-filter.html)
- [Display Filter Reference](https://www.wireshark.org/docs/dfref/)
- Study notes: TryHackMe - TShark: The Basics; TShark: CLI Wireshark Features.
