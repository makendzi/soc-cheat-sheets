# Zeek Practical Cheat Sheet

A command-oriented reference for offline PCAP analysis and SOC investigations. Companion to [Zeek Cheat Sheet](zeek-cheat-sheet.md). No exercise answers or lab-specific indicators.

## 1. Start an Investigation

```bash
zeek -v                         # Version
ls -lah                         # Available captures and logs
mkdir -p analysis && cd analysis
zeek -r ../capture.pcap          # Generate logs in current directory
ls -lh *.log
grep '^#fields' conn.log         # Available field names
```

If checksum offloading causes packets to be ignored, try `zeek -C -r ../capture.pcap`. `-C` disables checksum validation. Use a fresh output directory for each run or scenario; do not overwrite original evidence. Replace example filenames, addresses and ports with values from the investigation.

For a configured live sensor: `zeekctl status`, `zeekctl start`, `zeekctl stop`. A common installation log path is `/opt/zeek/logs/current/`. Offline analysis does not require starting the sensor.

## 2. Choose the Right Log

| Question | Log | Useful fields |
|---|---|---|
| IPs, ports, protocols, traffic volume | `conn.log` | `uid`, `id.orig_h`, `id.orig_p`, `id.resp_h`, `id.resp_p`, `service`, `orig_bytes`, `resp_bytes` |
| Domains, query types, DNS failures | `dns.log` | `query`, `qtype_name`, `rcode_name`, `answers` |
| URLs, HTTP requests, user agents | `http.log` | `host`, `uri`, `method`, `user_agent`, `status_code`, `resp_fuids` |
| Files, MIME types, hashes | `files.log` | `fuid`, `conn_uids`, `filename`, `mime_type`, `md5`, `sha256` |
| Alerts and signature hits | `notice.log`, `signatures.log` | `note`, `msg`, `uid`, `sig_id`, `src_addr`, `dst_addr` (as applicable) |
| TLS names and versions | `ssl.log` | `server_name`, `version`, `uid` |
| FTP commands and replies | `ftp.log` | `command`, `reply_code`, `uid` |
| Hostnames and addresses | `dhcp.log` | `host_name`, `assigned_addr`, `mac` (check schema) |
| Unusual protocol behavior | `weird.log` | `name`, `uid` |

Logs and fields depend on the capture, Zeek version and loaded policies. Check `#fields` before running a query. `-` normally means an unset value; `zeek-cut` expects Zeek TSV logs, not JSON.

## 3. Essential CLI Pipelines

```bash
zeek-cut -u ts uid id.orig_h id.resp_h id.resp_p < conn.log
```

`-u` formats timestamps in UTC. `zeek-cut` returns columns in the requested order; `$1`, `$2`, etc. in `awk` refer to that order, not the original log.

| Command fragment | Purpose |
|---|---|
| `grep -Fi 'text'` | Literal, case-insensitive search |
| `grep -vF 'text'` | Exclude matching lines |
| `grep -cF 'text'` | Count matching lines |
| `sort -u` | Unique rows |
| `sort \| uniq -c \| sort -nr` | Frequency ranking |
| `sort -u \| wc -l` | Number of distinct rows |
| `cut -f 1` | First tab-separated field |
| `cut -d '.' -f 1-2` | First two dot-separated components |
| `head -20` / `tail -20` | First / last 20 rows |
| `column -t -s $'\t' \| less -S` | Read wide TSV output (Bash) |

### Filter, then count

```bash
# Exact source port
zeek-cut id.orig_p id.resp_h < conn.log | awk -F '\t' '$1 == 38706'

# TCP connections to destination port 80
zeek-cut proto id.resp_p < conn.log | awk -F '\t' '$1 == "tcp" && $2 == 80'

# Unique destination IPs for one source
zeek-cut id.orig_h id.resp_h < conn.log |
  awk -F '\t' '$1 == "192.0.2.10" {print $2}' | sort -u

# Most frequent destinations
zeek-cut id.resp_h < conn.log | sort | uniq -c | sort -nr | head -20

# Count records (without Zeek header lines)
zeek-cut uid < conn.log | wc -l
```

`awk`: `==` exact match, `!=` not equal, `~` regex match, `!~` regex exclusion, `&&` AND, `||` OR. Use `-F '\t'` for fields containing spaces. Apply `sort -u` to the field you actually want to count; counting distinct full rows gives a different result.

## 4. Anomalous DNS

```bash
# Overview: source, domain, type, status and answers
zeek-cut -u ts id.orig_h query qtype_name rcode_name answers < dns.log

# Most frequently queried names
zeek-cut query < dns.log | sort | uniq -c | sort -nr | head -20

# Longest queries (length in first column)
zeek-cut query < dns.log |
  awk -F '\t' '$1 != "-" {print length($1), $1}' | sort -nr | head -20

# Count queries longer than a given threshold (example: 60 characters)
zeek-cut query < dns.log | awk 'length($0)>60' | wc -l

# Failed lookups and TXT queries
zeek-cut id.orig_h query qtype_name rcode_name < dns.log |
  awk -F '\t' '$4 == "NXDOMAIN" || $3 == "TXT"'

# Unique source IPs for a specific queried name
zeek-cut id.orig_h query < dns.log |
  awk -F '\t' '$2 == "example.com" {print $1}' | sort -u
```

Investigate long or unusual subdomains, repeated parent domains, high query frequency, TXT activity and unusual response patterns. Compare with normal traffic. DNS tunneling is a hypothesis, not a conclusion based on length alone. Splitting domains with `cut` is not reliable for all public suffixes (e.g. `.co.uk`).

## 5. Phishing and File Transfers

```bash
# HTTP request overview
zeek-cut -u ts uid id.orig_h id.resp_h method host uri status_code < http.log

# Rank user agents
zeek-cut user_agent < http.log | sort | uniq -c | sort -nr | head -20

# Identify file-related HTTP transactions
zeek-cut uid host uri status_code resp_fuids < http.log

# File metadata and existing hashes
zeek-cut fuid conn_uids filename mime_type md5 sha256 < files.log

# File MIME types by frequency
zeek-cut mime_type < files.log | sort | uniq -c | sort -nr
```

Follow suspicious domains to HTTP requests and file records. Match `http.log` response FUIDs to `files.log` `fuid`; use `conn_uids` for associated connections. Filenames can be missing or misleading. Compare actual file type with the claimed extension. If the task asks for a supplied log hash, use that record rather than a newly generated hash.

If hashes are unset, reprocess the original capture in a new directory (paths below assume the original PCAP is one directory above):

```bash
zeek -r ../capture.pcap policy/frameworks/files/hash-all-files
zeek-cut fuid mime_type md5 sha256 < files.log
```

For authorized offline file recovery, Zeek also provides `policy/frameworks/files/extract-all-files`. Use a separate isolated evidence directory; inspect any recovered file with `file` and compute hashes using `md5sum` or `sha256sum`. Missing bytes, encrypted transfers and capture truncation may prevent complete hashing. Never execute recovered files or upload private evidence to public services.

## 6. Log4j Investigation

```bash
# HTTP records with potential exploitation indicators
zeek-cut -u ts uid id.orig_h id.resp_h host uri user_agent < http.log |
  grep -Ei 'jndi|ldap|rmi|log4j'

# Inspect available alert types and messages
zeek-cut -u ts uid note msg < notice.log

# Review DNS and subsequent connections for the affected host
zeek-cut -u ts id.orig_h query answers < dns.log
zeek-cut -u ts id.orig_h id.resp_h id.resp_p service < conn.log |
  awk -F '\t' '$2 == "192.0.2.10"'
```

Start with suspicious HTTP requests, identify the targeted server, and check its later network activity. Look for corresponding DNS resolutions and unexpected outbound connections. Literal keyword searches miss encoded or obfuscated indicators and cannot establish successful exploitation. Inspect relevant packet streams if the required request header is not logged.

## 7. Notices, Signatures and Scripts

```bash
# Apply a supplied signature or trusted script to a PCAP
zeek -C -r capture.pcap -s detection.sig
zeek -C -r capture.pcap analysis.zeek
zeek -C -r capture.pcap -s detection.sig analysis.zeek

# Built-in FTP brute-force detector
zeek -C -r capture.pcap policy/protocols/ftp/detect-bruteforcing

# Review signature matches and alerts
zeek-cut -u ts uid src_addr dst_addr sig_id < signatures.log
zeek-cut -u ts uid note msg < notice.log

# Count matching FTP alert records (partial match)
zeek-cut msg < notice.log | grep -cF 'FTP Brute-force Attempt!'

# Count unique non-empty connection IDs associated with matching alerts
zeek-cut uid msg < notice.log |
  awk -F '\t' '$1 != "-" && $1 != "" && $2 ~ /FTP Brute-force Attempt!/ {print $1}' |
  sort -u | wc -l

# Count rejected FTP PASS commands (if present in the capture/log)
zeek-cut command reply_code < ftp.log |
  awk -F '\t' '$1 == "PASS" && $2 == 530' | wc -l
```

`.sig` files contain signatures; `.zeek` files contain event-driven scripts. The built-in FTP detector reports aggregated notices (`FTP::Bruteforcing`), whereas custom signatures can produce different notice messages. Alert count, connection count and failed login count are different metrics. Inspect the actual message and schema first.

## 8. Packages and Correlation

`zkg list` lists installed packages; `zkg refresh` refreshes package metadata. Load a trusted installed package with `zeek -r capture.pcap PACKAGE_NAME`. Use `zkg install PACKAGE_NAME`, `zkg remove PACKAGE_NAME` and `zkg upgrade` only when authorized; prefer the lab's existing packages. GeoIP enrichment requires a compatible package/database and is approximate.

```bash
# Pivot on a known UID across available TSV logs
UID_TO_FIND='REPLACE_WITH_UID'
grep -nF -- "$UID_TO_FIND" ./*.log

# Read one connection with context
zeek-cut -u ts uid id.orig_h id.resp_h service duration < conn.log |
  awk -F '\t' -v uid="$UID_TO_FIND" '$2 == uid'
```

Connection UID links records for the same connection. DNS and later HTTP traffic may have different UIDs; correlate by IP, domain and time. File records use FUIDs and may reference multiple connection UIDs.

## 9. Investigation Checklist

- Identify the question: count records, distinct values, or extract an exact field?
- Select the relevant log and inspect `#fields`.
- Filter first, then aggregate or count. Inspect a few results before counting.
- Keep original timestamps, UIDs, FUIDs and evidence paths.
- Verify conclusions against another log or the PCAP. An alert is not proof of compromise.

## References

- [TryHackMe — Zeek](https://tryhackme.com/room/zeekbro)
- [TryHackMe — Zeek Exercises](https://tryhackme.com/room/zeekbroexercises)
- [Zeek — Logs tutorial](https://docs.zeek.org/en/current/tutorial/logs.html)
- [Zeek — Log reference](https://docs.zeek.org/en/current/reference/zeekscript/log-files.html)
- [Zeek — File hashing policy](https://docs.zeek.org/en/lts/scripts/policy/frameworks/files/hash-all-files.zeek.html)
- [Zeek — FTP brute-forcing detector](https://docs.zeek.org/en/current/scripts/policy/protocols/ftp/detect-bruteforcing.zeek.html)

Based on seven pages of training notes (PCAP processing, CLI filtering, signatures, scripts and packages). Investigation examples are supplementary, not room solutions. Commands assume Bash and TSV logs; adapt fields to the local Zeek version.
