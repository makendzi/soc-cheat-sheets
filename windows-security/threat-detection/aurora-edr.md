# Aurora EDR — Sigma Detection & Endpoint Investigation

A practical Windows endpoint detection reference for SOC analysts. Based on Aurora EDR study notes (pages 19–22), expanded with the Nextron user manual and original investigation examples.

## Quick Reference

| Task | Command / location |
|---|---|
| List supported options | `aurora-agent.exe --help` |
| Run interactively | `aurora-agent.exe -c agent-config-minimal.yml` |
| Install as a service | `aurora-agent.exe --install -c agent-config-reduced.yml` |
| Check service health | `aurora-agent.exe --status` |
| Detailed service statistics | `aurora-agent.exe --status --trace` |
| Machine-readable service status | `aurora-agent.exe --status --json` |
| Observe incoming telemetry | `aurora-agent.exe --trace` |
| Save diagnostic telemetry | `aurora-agent.exe --trace > aurora-trace.log` |
| Debug initialization | `aurora-agent.exe --debug` |
| Write alerts to a file | `aurora-agent.exe --logfile aurora.log --json` |
| Include Aurora event identifiers in messages | `aurora-agent.exe --print-event-id` |
| View local alerts | Event Viewer → Windows Logs → Application |
| Add custom Sigma rules | `custom-signatures\sigma-rules\` |
| Inspect event-source mappings | `log-sources\` |

> Commands use `aurora-agent.exe`, as in the training VM. Some distributions use `aurora-agent-64.exe`. Run commands from the correct working directory in an elevated CMD when required. Check the installed version, license and `--help` before using a flag. Examples below are documentation-based, not execution-tested.

## 1. Architecture and purpose

```text
Windows endpoint telemetry (ETW / event logs / other enabled sources)
                         |
                 Aurora Agent
                         |
              Sigma / IOC evaluation
                         |
              Alert + event context
                         |
      Application log / file / configured collector
                         |
                  SOC investigation
```

Aurora evaluates endpoint events against detection logic. A rule match is a lead, not proof of compromise. A missing alert is not proof of safety. Coverage depends on configuration, supported event sources, rule compatibility and agent health.

| Tool | Main analytical role |
|---|---|
| Aurora | Endpoint rule matching and alert generation |
| Sysmon | Detailed endpoint activity telemetry |
| Sigma | Portable behavioral detection definitions |
| YARA | Matching patterns in files or memory |
| Osquery | Querying host state |
| Splunk / Elastic | Centralized search and correlation |

## 2. Run and configure the agent

From the agent package directory, using an authorized Windows lab:

```cmd
aurora-agent.exe --help
aurora-agent.exe -c agent-config-minimal.yml
```

The `-c` option selects a YAML configuration. Inspect the supplied preset rather than assuming it enables all telemetry.

| Preset | Selection guidance |
|---|---|
| `agent-config-minimal.yml` | Small footprint; verify required coverage |
| `agent-config-reduced.yml` | Reduced collection; check gaps |
| `agent-config-standard.yml` | General starting point for evaluation |
| `agent-config-intense.yml` | Higher telemetry cost; use selectively in a lab |

For persistent operation, install from an elevated terminal after checking the package and license:

```cmd
aurora-agent.exe --install -c agent-config-reduced.yml
aurora-agent.exe --status
```

The installation may copy rules and settings to a different directory. The vendor documents `C:\Program Files\Aurora Agent\`; the training VM may use `C:\Program Files\Aurora-Agent\`. Inspect the actual installation. Do not start overlapping diagnostic and production instances without understanding their interaction.

## 3. Health and troubleshooting

```cmd
aurora-agent.exe --status
aurora-agent.exe --status --json
aurora-agent.exe --status --trace
```

Review:

- Service state and uptime: was the agent operating during the incident?
- Rule and signature revisions: which detection logic was available?
- Loaded rules and rule paths: is the intended rule set present?
- Active modules and outputs: is the relevant sensor and destination enabled?
- Missed events: could collection pressure explain gaps?
- Matches and suppressed matches: was an alert filtered?
- Response-action status: distinguish reporting from containment.

Record the collection time and version with the output. A current healthy status does not establish historical uptime.

### Debug versus trace

```cmd
aurora-agent.exe --debug
aurora-agent.exe --trace > aurora-trace.log
```

Debug helps diagnose startup and configuration issues. Standalone trace is a diagnostic mode for observing input events; do not treat it as normal rule-matching operation. The vendor describes standalone trace as passive collection without Sigma/IOC evaluation. In contrast, `--status --trace` requests detailed statistics from an already running service. Diagnostic output can be very large and contain sensitive data. Use a short collection window and protect the file.

## 4. Outputs and alert retrieval

The default local destination is the Windows Application log. Inspect the provider, time, event ID, message and Details/XML view. Aurora can also produce files and forward to configured UDP/TCP collectors. Use an approved collector; do not assume these transports provide encryption.

```cmd
aurora-agent.exe --logfile aurora.log --json --print-event-id
```

Use a separate lab instance/configuration for this example. JSON is useful for ingestion, but inspect the actual schema before writing queries. File retention and rotation must be configured for expected volume.

### Find Aurora records with PowerShell

Discover the provider name instead of assuming it:

```powershell
Get-WinEvent -ListProvider '*Aurora*' |
    Select-Object Name
```

Replace `ACTUAL_PROVIDER` below with the returned provider. If no provider is found, inspect Application log entries in Event Viewer and confirm the configured output.

```powershell
$provider = 'ACTUAL_PROVIDER'
$start = (Get-Date).AddHours(-2)
Get-WinEvent -FilterHashtable @{
    LogName = 'Application'
    ProviderName = $provider
    StartTime = $start
} | Select-Object TimeCreated, Id, ProviderName, Message
```

Find process-related matches:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Application'
    ProviderName = $provider
    Id = 1, 10, 300, 500
    StartTime = $start
} | Select-Object TimeCreated, Id, Message
```

For an exported EVTX, use the saved evidence rather than the live log:

```powershell
Get-WinEvent -Path 'C:\Evidence\Application.evtx' |
    Where-Object { $_.ProviderName -eq $provider } |
    Select-Object TimeCreated, Id, Message
```

## 5. Aurora Event IDs

These IDs belong to **Aurora**, not the Sysmon provider. Many low-numbered IDs resemble Sysmon categories, but an Aurora event represents a detection match, not necessarily every underlying event. The following is a selected reference from the vendor's event ID list; verify against the deployed version.

| ID | Detection category | Investigation pivot |
|---|---|---|
| 1 | Process start | Image, arguments, parent, account |
| 3 | Network activity | Destination, port, originating process |
| 6, 7 | Driver / image loading | Path, signature, reputation |
| 8, 10 | Remote thread / process access | Source and target process, access context |
| 11, 23 | File creation / deletion | Path, process, timeline |
| 12 | Registry activity | Key, value, writer |
| 17, 19 | Pipe / WMI activity | Related process and object |
| 22 | DNS activity | Query name, source, frequency |
| 99 | Other Sigma detection | Rule name and underlying event |

| ID | Operational meaning |
|---|---|
| 95–97 | Rule loading error, reload, or absence (respectively) |
| 102 / 103 | Agent startup / termination |
| 104 / 105 | Expired / missing valid license |
| 107 / 108 | High event volume from a process / internal panic |
| 6000 / 6001 | Response performed / simulated |

| ID | Additional detector or module |
|---|---|
| 200 | BeaconHunter |
| 300 | LSASS dump detector |
| 400 | ETW Canary |
| 500 | Process tampering |
| 600 | Temporary driver loading |
| 700 | Command-line mismatch |
| 1301 | Filename IOC match |

Module events require context: an operational message is not automatically an attack. For the complete list (including other IDs in the training notes), use the official reference linked at the end.

## 6. Sigma rules and custom detections

Sigma describes a behavior to match. YAML uses spaces for indentation; field names and values must match the intended source. A valid YAML document can still be an ineffective Sigma rule.

| Component | Purpose |
|---|---|
| `title` | Human-readable detection name |
| `id` | Stable unique identifier |
| `status` | Rule maturity |
| `logsource` | Relevant event category / product / service |
| `detection` | Fields and values to match |
| `condition` | Logic combining selections |
| `falsepositives` | Expected benign matches |
| `level` | Suggested severity, not proof of compromise |

### Safe custom rule validation exercise

Use a harmless marker in a process command line in an isolated lab. This is an original example, not a production threat detection.

```yaml
title: Aurora Lab Process Marker
id: 5cd28b12-7b6f-4bb6-b7b3-370b187b9c15
status: test
description: Validates process creation telemetry and Sigma matching in a lab.
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\cmd.exe'
        CommandLine|contains: 'AURORA_LAB_MARKER_2026'
    condition: selection
falsepositives:
    - Authorized detection validation
level: medium
```

Save as `aurora-lab-marker.yml` under `custom-signatures\sigma-rules\` in the relevant package/installation. Check the `log-sources` mappings for `process_creation`, `Image` and `CommandLine`. Load or reload rules using the supported procedure for the installed version; check status and rule-loading messages before testing. Keep existing built-in rules when specifying custom rule paths explicitly.

From the lab terminal:

```cmd
cmd.exe /c echo AURORA_LAB_MARKER_2026
```

Expected: a process creation detection for the custom rule if all mappings, settings and severity thresholds permit it. Run a negative control (`cmd.exe /c echo ordinary_test`) and check that it does not match this rule. Other rules may legitimately alert. Record the observed results, not just expectations. Remove the lab rule after testing through the approved configuration workflow.

### Validation checklist

- Rule loads without errors and is not excluded by severity or filters.
- Relevant telemetry is present and the field names are mapped correctly.
- Positive test produces the expected rule ID and context.
- Negative test does not trigger the custom rule.
- Alert arrives at the intended output and is searchable in the SIEM.
- No automatic destructive response is enabled for an experimental rule.

## 7. SOC alert triage workflow

1. Identify alert time, host, user, provider, rule ID and rule title.
2. Read the underlying event and determine exactly what condition matched.
3. Pivot to related process creation, parent/child events and network activity.
4. Check signatures, executable paths, hashes and known administrative activity.
5. Search for the same behavior on other hosts and establish scope.
6. Record facts, hypotheses, confidence, gaps and proposed response.
7. Escalate according to organizational incident procedures. Preserve evidence before disruptive actions.

### Useful correlation fields

| Evidence | Fields to locate (names vary by source) |
|---|---|
| Process | Image, CommandLine, PID, ProcessGuid, parent, user |
| Network | Process identity, destination IP/port, DNS name |
| File | Path, hash, signature, creator process |
| Registry | Key/value, data, writer |
| Rule | Rule ID, title, level, matched fields |
| Context | Host, timestamp, provider, event record ID |

Use a process GUID or a PID plus host and lifetime when available. PIDs can be reused. Normalize timestamps before correlating sources.

## 8. Example SIEM pivots

These are illustrative KQL/SPL queries, not a guaranteed Aurora schema. They assume Windows events are collected and parsed into the named fields. Identify the actual provider first; replace `ACTUAL_PROVIDER`.

**Elastic KQL:**

```kql
winlog.provider_name: "ACTUAL_PROVIDER" AND winlog.event_id: (1 OR 10 OR 300 OR 500)
```

**Splunk SPL:**

```spl
index=windows ProviderName="ACTUAL_PROVIDER" EventCode IN (1,10,300,500)
| table _time host ProviderName EventCode Message
| sort 0 _time
```

If nothing matches, inspect one raw Aurora event and check index, time range and field extraction before changing the detection hypothesis. Do not assume Sysmon field names also exist in Aurora alert records.

## 9. Investigation playbooks

### A. Suspicious process alert

- Start with an Aurora process detection (ID 1).
- Inspect the matched command, image path, user and parent.
- Correlate with Sysmon 1 or Security 4688 where collected.
- Pivot to file creation and connections within the process lifetime.
- Consider software deployment, scripts and legitimate administration before deciding.

### B. Possible credential access

- Start with ID 300 or an ID 10 alert involving LSASS.
- Identify source process, target, signature and granted access where available.
- Correlate with Sysmon 10 and relevant process creation evidence.
- Check whether known security tools or diagnostic software explain the access.
- Escalate unexplained access; distinguish suspected access from proven credential theft.

### C. Suspicious DNS / network communication

- Start with ID 22, ID 3 or a BeaconHunter event.
- Examine destination, frequency, process identity and parent lineage.
- Compare with normal traffic for the host and application.
- Correlate with DNS resolver, proxy or firewall logs for actual network activity.
- Document whether data transfer is confirmed or only suspected.

## 10. Common mistakes

| Mistake | Better approach |
|---|---|
| Treating Aurora ID 1 as every process start | Verify provider and use raw telemetry for complete process coverage |
| Assuming no match means no attack | Check sensor coverage, rules, filters and health |
| Confusing standalone trace with active detection | Use trace for diagnostics and normal operation for rule validation |
| Using a custom rule with an incorrect logsource | Inspect local source definitions and mappings |
| Overwriting built-in rule paths | Preserve intended default paths when configuring custom ones |
| Counting alerts as unique incidents | Deduplicate and correlate related evidence |
| Enabling automatic response before testing | Start with observation and approved lab validation |
| Treating severity as certainty | Review evidence and false positives independently |

## 11. Evidence template

```text
Alert time (UTC):
Host / user:
Aurora version / rule revision:
Provider / event ID / record ID:
Rule title / ID / severity:
Matched behavior:
Related process / file / network evidence:
Benign explanations checked:
Confidence and limitations:
Scope and recommended next action:
```

## References

- Training notes: Aurora EDR, pages 20–22; Sigma YAML structure, page 19.
- [Aurora usage](https://aurora-agent-manual.nextron-systems.com/en/latest/usage/usage.html)
- [Installation](https://aurora-agent-manual.nextron-systems.com/en/latest/usage/installation.html)
- [Configuration](https://aurora-agent-manual.nextron-systems.com/en/latest/usage/configuration.html)
- [Event ID list](https://aurora-agent-manual.nextron-systems.com/en/latest/usage/event-id-list.html)
- [Custom signatures and IOCs](https://aurora-agent-manual.nextron-systems.com/en/latest/usage/custom-signatures.html)
- [Debugging](https://aurora-agent-manual.nextron-systems.com/en/latest/usage/debugging.html)
- [Vendor explanation of ETW and trace mode](https://www.nextron-systems.com/2025/07/31/aurora-leveraging-etw-for-advanced-threat-detection/)
- [Function tests](https://aurora-agent-manual.nextron-systems.com/en/latest/usage/function-tests.html)

*Scope: Windows Aurora Agent. Linux Aurora and centralized management are outside this guide. Commands and example rules require validation in the deployed environment.*
