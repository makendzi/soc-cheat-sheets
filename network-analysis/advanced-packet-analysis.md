# Advanced Packet Analysis Cheat Sheet

Practical Wireshark and TShark reference for SOC investigations and network forensics.

## 1. Initial PCAP Analysis

```bash
# Capture metadata
capinfos capture.pcap

# Protocol hierarchy
tshark -r capture.pcap -q -z io,phs

# IP endpoints
tshark -r capture.pcap -q -z endpoints,ip

# TCP conversations
tshark -r capture.pcap -q -z conv,tcp

# UDP conversations
tshark -r capture.pcap -q -z conv,udp
```

In Wireshark, use:

- Statistics → Protocol Hierarchy
- Statistics → Endpoints
- Statistics → Conversations
- Statistics → I/O Graphs

Start with traffic characteristics before inspecting individual packets.

## 2. Essential Wireshark Display Filters

| Filter | Purpose |
|---|---|
| `ip.addr == 192.0.2.10` | Traffic involving an IP |
| `ip.src == 192.0.2.10` | Traffic from a source |
| `ip.dst == 192.0.2.10` | Traffic to a destination |
| `tcp.port == 443` | TCP port 443 traffic |
| `udp.port == 443` | Potential QUIC traffic |
| `tcp.stream == 2` | Specific TCP stream |
| `http.request` | HTTP requests |
| `http.response` | HTTP responses |
| `dns` | DNS traffic |
| `tls` | TLS traffic |
| `icmp` | ICMP traffic |
| `tcp.analysis.retransmission` | TCP retransmissions |
| `frame.len > 1000` | Frames larger than 1000 bytes |

Combine filters using `&&`, `||` and `!`.

## 3. TShark Syntax

```bash
tshark -r capture.pcap -Y '<FILTER>' -T fields -e <FIELD>
```

| Option | Purpose |
|---|---|
| `-r` | Read capture file |
| `-Y` | Apply display filter |
| `-T fields` | Output selected fields |
| `-e` | Select a field |
| `-q` | Suppress normal packet output |
| `-z` | Generate statistics |
| `-w` | Write packets to a capture file |
| `-V` | Display detailed packet information |

## 4. TCP and Network Scanning

### Initial SYN Packets

```wireshark
tcp.flags.syn == 1 && tcp.flags.ack == 0
```

### Connection Resets

```wireshark
tcp.flags.reset == 1
```

Investigate:

- One source contacting many destinations.
- One source contacting many ports.
- Repeated unanswered connection attempts.
- Unexpected administrative connections.

SYN packets alone do not confirm scanning. Check connection responses and legitimate activity.

## 5. HTTP Analysis

| Filter | Purpose |
|---|---|
| `http.request.method == "GET"` | GET requests |
| `http.request.method == "POST"` | POST requests |
| `http.response.code == 200` | Successful responses |
| `http.response.code >= 300 && http.response.code < 400` | Redirect responses |
| `http.cookie` | HTTP cookies |
| `http.authorization` | Authorization headers |

### Extract HTTP Metadata

```bash
tshark -r capture.pcap -Y 'http.request' \
  -T fields \
  -e frame.time \
  -e ip.src \
  -e ip.dst \
  -e http.request.method \
  -e http.host \
  -e http.request.uri \
  -e http.user_agent
```

Review repeated requests, unexpected User-Agents, unusual destinations and suspicious uploads.

Treat cookies and authorization headers as sensitive evidence.

## 6. Stream Analysis

Wireshark:

Right-click packet → Follow → TCP Stream

TShark:

```bash
tshark -r capture.pcap -q -z "follow,tcp,ascii,2"
```

Replace `2` with the relevant stream number.

Use stream reassembly to examine complete requests, responses, headers and visible payloads.

### Decode Base64

```bash
printf '%s' 'SGVsbG8=' | base64 -d
```

Base64 is encoding, not encryption.

Never execute decoded commands or suspicious payloads.

## 7. DNS Analysis

| Filter | Purpose |
|---|---|
| `dns.flags.response == 0` | DNS queries |
| `dns.flags.response == 1` | DNS responses |
| `dns.flags.rcode == 3` | NXDOMAIN responses |
| `dns.qry.type == 16` | TXT queries |
| `dns.qry.name contains "example"` | Domain substring search |

### Extract DNS Records

```bash
tshark -r capture.pcap -Y 'dns' \
  -T fields \
  -e frame.time \
  -e ip.src \
  -e dns.qry.name \
  -e dns.qry.type \
  -e dns.flags.rcode \
  -e dns.a
```

Investigate unusual query frequency, long subdomains, repeated failures and unexpected record types.

Compare against legitimate DNSSEC, CDN and application traffic.

## 8. TLS and Encrypted Traffic

| Filter | Purpose |
|---|---|
| `tls.handshake.type == 1` | Client Hello |
| `tls.handshake.type == 2` | Server Hello |
| `tls.handshake.type == 11` | Certificate messages, when visible |
| `tls.handshake.extensions_server_name` | Visible SNI |
| `quic` | Recognized QUIC traffic |

Review:

- TLS versions and visible certificate information.
- SNI and destination reputation.
- JA3/JA4 fingerprints, when supported.
- Connection timing and traffic volume.
- Unexpected originating processes.

TLS fingerprints are supporting indicators, not definitive malware identifiers.

Encrypted payloads may be unavailable without authorized decryption material.

## 9. ICMP and Protocol Anomalies

| Filter | Purpose |
|---|---|
| `icmp.type == 8` | Echo requests |
| `icmp.type == 0` | Echo replies |
| `icmp.type == 8 && frame.len > 1000` | Large echo request frames |
| `ssh` | Recognized SSH traffic |
| `ftp` | Recognized FTP traffic |
| `smb2` | SMB2/SMB3 traffic |

Investigate unusual payload sizes, repeated communication and unexpected protocol-port combinations.

A port number does not guarantee which application protocol is running.

Use **Analyze → Decode As** when protocol identification requires manual inspection.

## 10. File Extraction and Hashing

Wireshark:

File → Export Objects → HTTP

TShark:

```bash
mkdir -p extracted

tshark -r capture.pcap -q \
  --export-objects http,extracted
```

Inspect extracted artifacts:

```bash
file extracted/*
sha256sum extracted/*
```

Compare file extensions, actual file types and hashes.

- Work in an isolated analysis environment.
- Never execute extracted suspicious files.
- Do not upload sensitive files to public analysis services.
- Extraction depends on protocol visibility and capture completeness.

## 11. Evidence Preservation

### Hash Original Capture

```bash
sha256sum capture.pcap
```

### Export Relevant Traffic

```bash
tshark -r capture.pcap \
  -Y 'ip.addr == 192.0.2.10' \
  -w evidence.pcapng
```

### Verify Exported Evidence

```bash
capinfos evidence.pcapng
sha256sum evidence.pcapng
```

Preserve the original capture. Filtered captures are supplementary evidence and may omit important context.

Record timestamps, frame numbers, stream identifiers, filters and file hashes.

## 12. Investigation Quick Reference

| Threat | Investigation Focus |
|---|---|
| Network Scanning | SYN packets, destinations, ports |
| C2 Beaconing | Connection intervals, repeated requests |
| Exfiltration | Outbound volume, uploads, transferred files |
| DNS Tunneling | Query length, frequency, unusual records |
| Lateral Movement | Internal administrative protocols |
| Malware Delivery | HTTP responses, redirects, file metadata |
| Encrypted C2 | TLS metadata, fingerprints, traffic patterns |
| Protocol Abuse | Unexpected protocols, ports and payloads |

## 13. Investigation Checklist

- [ ] Preserve and hash the original PCAP.
- [ ] Review endpoints, conversations and protocols.
- [ ] Identify suspicious hosts and connections.
- [ ] Inspect relevant streams and application metadata.
- [ ] Correlate DNS, HTTP, TLS and endpoint evidence.
- [ ] Extract relevant artifacts safely.
- [ ] Document findings and visibility limitations.
- [ ] Separate confirmed evidence from hypotheses.

## References

- Wireshark User's Guide.
- TShark Manual.
- TryHackMe - Advanced Packet Analysis.
