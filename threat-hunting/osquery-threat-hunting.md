# Osquery — Threat Hunting Cheat Sheet

A practical SQL reference for endpoint triage, host investigation, and evidence-driven threat hunting. Windows is the primary focus; Linux alternatives are marked separately.

## Quick Reference

| Objective | Command / query |
|---|---|
| Start interactive shell | `osqueryi` |
| Help | `.help` |
| Discover tables | `.tables` |
| Find process-related tables | `.tables process` |
| Inspect columns | `.schema processes` |
| Inspect sample rows | `SELECT * FROM processes LIMIT 5;` |
| Host identity | `SELECT * FROM system_info;` |
| OS version | `SELECT * FROM os_version;` |
| Running processes | `SELECT pid, parent, name, path, cmdline FROM processes;` |
| Local accounts | `SELECT uid, username, directory FROM users;` |
| Logged-in users | `SELECT * FROM logged_in_users;` |
| Installed software (Windows) | `SELECT name, version FROM programs;` |
| Connections | `SELECT * FROM process_open_sockets;` |
| Listening ports | `SELECT * FROM listening_ports;` |
| Services (Windows) | `SELECT * FROM services;` |
| Scheduled tasks (Windows) | `SELECT * FROM scheduled_tasks;` |
| Startup entries | `SELECT * FROM startup_items;` |
| File metadata | `SELECT * FROM file WHERE path = '/tmp/example.txt';` |
| File hashes | `SELECT * FROM hash WHERE path = '/tmp/example.txt';` |
| Query output as JSON | `.mode json` |
| Exit | `.quit` |

## 1. What Osquery Does

Osquery exposes operating-system information through SQLite-style virtual tables. Most inventory tables describe the current state of a host, not a complete historical record. `osqueryi` is the interactive shell; `osqueryd` supports scheduled collection. Historical event data requires appropriate collection and configuration before the activity occurs.

| Tool | Main use |
|---|---|
| Osquery | Inspect endpoint state and configured event telemetry |
| SIEM | Search and correlate previously collected events |
| Sysmon | Record configured Windows activity |
| Volatility | Examine captured memory offline |
| YARA | Identify matching content patterns |

Run queries only on authorized systems. Elevation may improve visibility but does not guarantee complete results. Table availability and columns depend on OS and version.

## 2. SQL Fundamentals

Start with `.tables`, then `.schema <table>` (replace the placeholder). Meta-commands begin with a dot and do not need a SQL semicolon.

```sql
SELECT name, version, install_location, install_date
FROM programs
LIMIT 5;
```

`SELECT` chooses columns; `FROM` chooses a table; `LIMIT` restricts returned rows. The example uses the Windows `programs` table.

```sql
SELECT COUNT(*) AS program_count FROM programs;
SELECT username, uid FROM users WHERE username = 'James';
```

| Operator | Meaning |
|---|---|
| `=` / `<>` | Equal / not equal |
| `>` / `>=` | Greater than / at least |
| `<` / `<=` | Less than / at most |
| `BETWEEN a AND b` | Inclusive range |
| `AND` / `OR` / `NOT` | Boolean logic |
| `IN (...)` | Match one of several values |
| `LIKE` | Pattern matching |
| `%` | Zero or more characters in ordinary SQL LIKE |
| `_` | One character in ordinary SQL LIKE |
| `IS NULL` | Test for a SQL null |
| `ORDER BY ... DESC` | Sort descending |
| `DISTINCT` | Remove duplicate result rows |

```sql
SELECT pid, name, path FROM processes
WHERE lower(name) IN ('powershell.exe', 'cmd.exe', 'pwsh.exe')
ORDER BY pid;
```

Use single quotes for text. Windows paths inside SQL strings use ordinary backslashes; JSON configuration strings require JSON escaping separately.

### Aggregation

```sql
SELECT name, COUNT(*) AS instances
FROM processes
GROUP BY name
ORDER BY instances DESC;
```

A large process count is not inherently suspicious. Compare against host role and baseline.

### JOIN: relate processes to users

```sql
SELECT p.pid, p.name, p.path, u.username
FROM processes AS p
LEFT JOIN users AS u ON p.uid = u.uid
LIMIT 20;
```

Aliases shorten table references. `LEFT JOIN` retains process rows without a matching account. UID mapping can be incomplete or platform-dependent; validate identity with platform-specific telemetry. Multiple matching rows may produce duplicates.

## 3. File Patterns and Constraints

Ordinary SQL `LIKE` is different from the special filesystem globbing used by tables such as `file`. Use direct constraints on supported columns rather than assuming a full disk inventory is available.

| File path pattern | Intended traversal |
|---|---|
| `/tmp/%` | One directory level |
| `/tmp/%%` | Recursive traversal |
| `/tmp/%.sh` | Matching names at one level |
| `C:\Users\%\Downloads\%` | Files within users' Downloads directories |

Check the installed version and schema; filesystem matching can differ from ordinary SQL matching. Avoid broad recursive scans in production.

```sql
SELECT path, size, mtime FROM file
WHERE path LIKE 'C:\Users\%\Downloads\%';
```

```sql
SELECT f.path, f.size, h.sha256
FROM file AS f JOIN hash AS h ON f.path = h.path
WHERE f.path = 'C:\Users\Public\example.exe';
```

Replace example paths with observed artifacts. Hashing reads file content; large scans may be expensive. A hash identifies content, not whether it is malicious. Do not execute suspicious files.

## 4. Investigation Workflow

1. Record case ID, host, collection time (UTC), OS, and osquery version (`SELECT * FROM osquery_info;`).
2. Inventory processes and identify unusual paths or parent-child relationships.
3. Correlate suspicious processes with sockets and listening ports.
4. Review relevant accounts, installed software, services and scheduled tasks.
5. Collect metadata and hashes of specific suspicious files.
6. Pivot to historical SIEM/EDR events for execution time, origin and impact.
7. Record evidence, competing explanations, confidence and visibility gaps.

## 5. Process Hunting

### Unusual execution locations (Windows)

```sql
SELECT pid, parent, name, path, cmdline FROM processes
WHERE lower(path) LIKE '%\appdata\local\temp\%'
   OR lower(path) LIKE '%\users\public\%'
   OR lower(path) LIKE '%\downloads\%';
```

Review publisher, parent process, user context and hash. Installers and updaters frequently run from temporary directories.

### Parent-child relationship

```sql
SELECT c.pid, c.name AS child, c.cmdline,
       p.pid AS parent_pid, p.name AS parent_name
FROM processes AS c
LEFT JOIN processes AS p ON c.parent = p.pid
WHERE lower(c.name) IN ('cmd.exe', 'powershell.exe', 'pwsh.exe');
```

Office applications spawning shells deserve investigation, but legitimate automation may do the same. A parent may already have exited; PID reuse can produce misleading associations. Correlate process creation timestamps and Sysmon ProcessGuid where available.

### Inspect a specific process

```sql
SELECT * FROM processes WHERE pid = 1234;
```

Replace `1234` with the observed PID. A PID is not a permanent identifier.

## 6. Network Hunting

```sql
SELECT p.pid, p.name, p.path, s.remote_address, s.remote_port,
       s.local_address, s.local_port, s.protocol, s.state
FROM process_open_sockets AS s
LEFT JOIN processes AS p ON s.pid = p.pid
WHERE s.remote_address NOT IN ('', '0.0.0.0', '::', '127.0.0.1', '::1')
  AND s.remote_port > 0;
```

This lists candidate remote sockets, not necessarily outbound traffic. Private addresses can appear; check direction with network telemetry. Protocol 6 is TCP; 17 is UDP. State reporting varies by platform.

```sql
SELECT l.pid, p.name, p.path, l.address, l.port, l.protocol
FROM listening_ports AS l
LEFT JOIN processes AS p ON l.pid = p.pid
ORDER BY l.port;
```

Investigate unexpected listeners against authorized services and host role. A listening port does not prove external reachability or malicious activity.

## 7. Accounts and Software

```sql
SELECT uid, username, directory FROM users ORDER BY username;
SELECT * FROM logged_in_users;
SELECT name, version, install_location, install_date FROM programs;
```

Windows `programs` is an inventory source, not a complete software execution history. Portable binaries may be absent. Account presence does not prove recent login; use Security 4624/4625 and account-management events for history.

Linux alternatives (depending on distribution):

```sql
SELECT * FROM deb_packages LIMIT 10;
SELECT * FROM rpm_packages LIMIT 10;
```

## 8. Persistence Hunting (Windows)

```sql
SELECT * FROM services;
SELECT * FROM scheduled_tasks;
SELECT * FROM startup_items;
```

After checking `.schema services`, narrow service review:

```sql
SELECT name, display_name, path, start_type, status
FROM services
WHERE lower(path) LIKE '%\temp\%'
   OR lower(path) LIKE '%\appdata\%';
```

Inspect service binary, arguments, account and start type. Compare with System 7045 / Security 4697 where available. Review task actions and startup paths; legitimate software often creates persistence entries.

For registry inspection, use explicit key constraints and inspect schema first:

```sql
SELECT * FROM registry
WHERE key = 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run';
```

This is one location, not comprehensive persistence coverage. For Linux, inspect `.schema crontab` and `.schema systemd_units` if supported.

## 9. Practical Playbooks

### A. Suspicious PowerShell alert

- Identify the host and PID from the alert; inspect current process and parent.
- Examine associated sockets and paths; hash any relevant on-disk executable.
- Pivot to historical Sysmon 1/3 and PowerShell 4103/4104.
- Document whether the process still exists and whether the historical command is available.

### B. Suspected malicious installer

- Review Downloads and Temp metadata; check known candidate hashes.
- Compare installed programs with the approved software inventory.
- Review newly suspected services, tasks and current processes.
- Use historical browser, file creation and process logs to establish the download/execution sequence.

### C. Unexpected network connection

- Pivot from remote IP and port to the associated PID, executable and parent.
- Review whether the process is expected to communicate with that destination.
- Check DNS, proxy and firewall history; determine direction and timing.
- Escalate based on corroborating evidence, not merely an unfamiliar IP.

## 10. Scheduled Collection and Limitations

`osqueryd` can execute scheduled queries and log changes or snapshots depending on configuration. Event tables need platform-specific publishers/subscribers and retention. Check the actual collection setup before interpreting an empty event table. Interactive queries do not retroactively reconstruct missing events.

## 11. Common Mistakes

| Mistake | Better approach |
|---|---|
| No such table | Check `.tables`, OS and version |
| No such column | Inspect `.schema <table>` |
| Empty file query | Provide supported path/directory constraint |
| Missing process | Check permissions, process lifetime and historical logs |
| PID treated as permanent | Correlate host, timestamps and stable event identifiers |
| `LIKE` treated as regex | Use SQL wildcards; check table-specific semantics |
| Counting JOIN rows as unique processes | Use `COUNT(DISTINCT p.pid)` when appropriate |
| All unknown connections called C2 | Validate destination and process behavior |
| Snapshot treated as proof of past execution | Correlate with historical telemetry |
| Broad recursive scan on production hosts | Scope to specific paths and approved limits |

## 12. Evidence Checklist

- [ ] Host, UTC collection time, osquery version and privileges recorded.
- [ ] Exact query and output preserved securely.
- [ ] Process identity and parent relationship validated.
- [ ] Network direction and timing checked with independent telemetry.
- [ ] File paths and hashes recorded where relevant.
- [ ] Benign explanations and visibility gaps documented.
- [ ] Sensitive output redacted before public sharing.

## Sources and Scope

The SQL shell basics, table discovery, schema inspection, installed-program examples, WHERE, wildcard patterns and JOIN are based on study notes from TryHackMe *Osquery: The Basics* (pages 8–12 of the supplied notes). Endpoint hunting examples, playbooks and evidence cautions are original extensions for practical SOC use.

- [Osquery SQL introduction](https://osquery.readthedocs.io/en/stable/introduction/sql/)
- [Interactive shell documentation](https://github.com/osquery/osquery/blob/master/docs/wiki/introduction/using-osqueryi.md)
- [Table schemas](https://github.com/osquery/osquery/tree/master/specs)
- [Windows services schema](https://github.com/osquery/osquery/blob/master/specs/windows/services.table)
- [Configuration](https://osquery.readthedocs.io/en/stable/deployment/configuration/)
- [File integrity monitoring](https://osquery.readthedocs.io/en/stable/deployment/file-integrity-monitoring/)

Examples are reference templates, not tested results from a live endpoint. Verify the local schema before running them.
