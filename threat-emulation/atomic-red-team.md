# Atomic Red Team — Detection Validation Cheat Sheet

A practical Windows-focused reference for SOC analysts and purple-team labs. Use only on explicitly authorized, isolated test systems.

## Quick Reference

Examples use `T1082` (System Information Discovery). Select a reviewed, Windows-compatible test before execution; test numbers can change between releases.

| Task | Command / parameter |
|---|---|
| Check module availability | `Get-Command Invoke-AtomicTest` |
| Read help | `Get-Help Invoke-AtomicTest -Full` |
| List tests | `Invoke-AtomicTest T1082 -ShowDetailsBrief` |
| Inspect test commands | `Invoke-AtomicTest T1082 -ShowDetails` |
| Select a test | `-TestNumbers $test` |
| Select by exact name | `-TestNames $name` |
| Select by GUID | `-TestGuids $guid` |
| Check dependencies | `Invoke-AtomicTest T1082 -TestNumbers $test -CheckPrereqs` |
| Obtain reviewed dependencies | `-GetPrereqs` |
| Supply custom arguments | `-InputArgs $customArgs` |
| Prompt for arguments | `-PromptForInputArgs` |
| Run selected discovery test | `Invoke-AtomicTest T1082 -TestNumbers $test` |
| Run defined cleanup | `Invoke-AtomicTest T1082 -TestNumbers $test -Cleanup` |
| Check GUI availability | `Get-Command Start-AtomicGUI -ErrorAction SilentlyContinue` |

## 1. Framework Overview

- **Atomic Red Team:** a library of small tests mapped to MITRE ATT&CK techniques.
- **Invoke-AtomicRedTeam:** a PowerShell execution module for the test library.
- **Invoke-AtomicTest:** the primary cmdlet used to inspect, select and execute tests.
- **Atomic test:** an individual procedure with its own supported platforms, inputs, executor, dependencies and optional cleanup.

A technique can have multiple tests. Passing a technique ID alone may execute every applicable test under that technique. Always select a single reviewed test first.

## 2. Lab Preparation

Use a disposable Windows VM, a snapshot, synthetic data and an isolated network. Keep Sysmon, Windows auditing and the EDR enabled; do not weaken protection simply to make a test succeed. Restrict external connectivity and review dependencies before permitting downloads. Record the module and test-library versions.

The following paths are from the training environment in the source notes; adjust them for your installation.

```powershell
Import-Module 'C:\Tools\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1'
$PSDefaultParameterValues['Invoke-AtomicTest:PathToAtomicsFolder'] = 'C:\Tools\AtomicRedTeam\atomics'
Get-Command Invoke-AtomicTest
Test-Path 'C:\Tools\AtomicRedTeam\atomics'
Get-ExecutionPolicy -List
```

The notes show a broad execution-policy bypass. This guide deliberately does not recommend that setting. Follow the lab's approved script policy and use trusted, reviewed modules.

## 3. Discover and Review Tests

```powershell
Invoke-AtomicTest T1082 -ShowDetailsBrief
Invoke-AtomicTest T1082 -ShowDetails
```

`-ShowDetailsBrief` lists available tests. `-ShowDetails` provides the information needed to review the actual procedure. Check the platform, commands, inputs, privileges, external destinations, dependencies and cleanup before selecting a test.

To inspect the local definition without executing it:

```powershell
Get-Content 'C:\Tools\AtomicRedTeam\atomics\T1082\T1082.yaml'
```

The YAML file is the definition; it is not itself a detection rule.

## 4. Test Selection and Prerequisites

```powershell
$test = [int](Read-Host 'Enter the reviewed Windows discovery test number')
Invoke-AtomicTest T1082 -TestNumbers $test -ShowDetails
Invoke-AtomicTest T1082 -TestNumbers $test -CheckPrereqs
```

| Parameter | Meaning |
|---|---|
| `-TestNumbers` | Select one or more numbered tests |
| `-TestNames` | Select by exact test name |
| `-TestGuids` | Select by unique test identifier; useful for reproducibility |
| `-CheckPrereqs` | Check whether declared dependencies are available |
| `-GetPrereqs` | Obtain missing dependencies; may download files or modify the VM |

A successful prerequisite check is not a safety guarantee. Review dependency commands independently. Only obtain dependencies from approved sources in an authorized environment.

## 5. Custom Inputs

Some tests define input arguments in their YAML. The names and types depend on the selected test.

- `-PromptForInputArgs` asks for values interactively.
- `-InputArgs` accepts a PowerShell hashtable of named values.
- Use synthetic identifiers and disposable paths, never production credentials or real confidential files.
- Record the input values used so the experiment can be reproduced and cleaned up consistently.

Generic syntax (illustrative, not a specific test definition):

```powershell
$customArgs = @{ example_argument = 'lab-value' }
```

Replace `example_argument` with a real input defined by the reviewed test. Do not assume every test accepts the same keys.

## 6. Review Multiple Techniques

The notes include PowerShell loops to enumerate techniques. The following example only lists test details; it does not execute a batch of tests.

```powershell
'T1082','T1057','T1007' | ForEach-Object {
    Write-Host "Reviewing $_"
    Invoke-AtomicTest $_ -ShowDetailsBrief
}
```

Avoid bulk execution: isolated tests make cause-and-effect correlation, cleanup and troubleshooting much easier.

## 7. Practical Detection Validation — System Information Discovery

**Hypothesis:** a reviewed discovery test that launches `systeminfo.exe` should produce process-creation telemetry when process auditing is enabled.

1. Select the Windows test whose reviewed definition invokes `systeminfo.exe`. If unavailable, choose another reviewed read-only discovery test and adapt the expected process name.
2. Record the hostname, account, test GUID, local time and UTC time. Verify SIEM ingestion before testing.
3. Run only the reviewed test in the disposable VM.

```powershell
$start = Get-Date
Invoke-AtomicTest T1082 -TestNumbers $test
$end = Get-Date
$start.ToUniversalTime().ToString('o')
$end.ToUniversalTime().ToString('o')
```

4. Check local telemetry, then SIEM ingestion, then detection-rule output.
5. Save evidence, run any defined cleanup and verify the lab state.

### Local Windows Logs

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    Id = 1
    StartTime = $start.AddMinutes(-1)
    EndTime = $end.AddMinutes(1)
} | Where-Object { $_.Message -match 'systeminfo\.exe' } |
    Select-Object TimeCreated, Id, Message
```

If Sysmon is unavailable, inspect Security Event ID 4688 when process creation auditing is enabled. Command-line capture for 4688 requires appropriate audit configuration.

### Splunk SPL

```spl
index=* (EventCode=1 OR EventID=1) Image="*systeminfo.exe"
| table _time host User Image CommandLine ParentImage ProcessGuid
| sort 0 _time
```

Restrict the time picker to the test window and filter to your lab host. Confirm that the event provider is Sysmon; Event ID 1 alone is not globally unique. Adapt field names to your ingestion schema.

### Elastic KQL

```kql
winlog.event_id: 1 AND process.name: "systeminfo.exe"
```

Add `host.name`, `user.name`, `process.command_line`, `process.parent.name`, `process.entity_id` and `@timestamp` to Discover where available. Confirm the provider and test window.

### Example Sigma Hunting Rule

```yaml
title: Systeminfo Process Observed
status: experimental
description: Identifies systeminfo execution for discovery telemetry validation.
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\systeminfo.exe'
    condition: selection
falsepositives:
    - Legitimate administration and inventory collection
level: informational
tags:
    - attack.discovery
    - attack.t1082
```

This is a low-specificity hunting rule, not a reliable standalone malicious-activity alert. Convert or load it using the approved backend and verify field mappings. A matching search does not prove that a deployed alert actually fired.

## 8. Expected Telemetry Reference

These are investigation leads, not guaranteed outputs of every Atomic test.

| Behavior | Potential telemetry | Useful fields |
|---|---|---|
| Process execution | Sysmon 1 / Security 4688 | Image, CommandLine, ParentImage, user, process identifier |
| PowerShell activity | PowerShell Operational 4103 / 4104 | Payload, ScriptBlockText |
| File creation | Sysmon 11 | TargetFilename, Image, ProcessGuid |
| Registry changes | Sysmon 12–14 | TargetObject, Details, Image |
| Scheduled task creation | Security 4698 | TaskName, TaskContent, SubjectUserName |
| Service installation | System 7045 / Security 4697 | ServiceName, ImagePath or ServiceFileName |
| Local account creation | Security 4720 | TargetUserName, SubjectUserName |
| Network activity | Sysmon 3 / 22 | DestinationIp, DestinationPort, QueryName |

Coverage depends on audit policy, Sysmon filtering, EDR configuration, test behavior and collection health. Sysmon network logging is not enabled by default in every configuration.

## 9. Detection Results and Troubleshooting

| Observation | Interpretation / next check |
|---|---|
| Test did not complete | Check test output, dependencies, supported platform and protection events |
| EDR prevented the action | Record prevention separately; do not disable protection to force success |
| No local event | Verify audit policy, provider, event filtering and actual test behavior |
| Local event exists, SIEM event absent | Check collector, ingestion delay, index and time range |
| SIEM event exists, rule misses | Check field mapping, rule logic, exclusions and schedule |
| Rule matches, no alert | Check rule deployment, alert thresholds, suppression and routing |
| Alert fires | Verify host, time, process context and false positives |

Use a benign administrative baseline to evaluate false positives. A single successful test validates only the tested behavior under that configuration; it does not establish full ATT&CK coverage.

## 10. Cleanup and GUI

Inspect cleanup instructions before execution. Use the same selected test and relevant custom inputs when invoking cleanup.

```powershell
Invoke-AtomicTest T1082 -TestNumbers $test -Cleanup
```

Some read-only tests do not define cleanup. Cleanup is not guaranteed to reverse every side effect: verify the resulting state and restore the snapshot when appropriate. Preserve evidence before restoring the VM.

The notes also show `Start-AtomicGUI`. This command depends on a separately available GUI component and may not exist in a standard module installation.

```powershell
Get-Command Start-AtomicGUI -ErrorAction SilentlyContinue
```

If available in your approved lab installation, consult its help before use.

## 11. Evidence Template

| Field | Record |
|---|---|
| ATT&CK technique | T1082 |
| Test name / GUID | |
| Module / atomics revision | |
| Host / user | |
| Start / end time (UTC) | |
| Expected telemetry | |
| Test outcome | Completed / prevented / failed |
| Local telemetry | Present / absent / unknown |
| SIEM telemetry | Present / absent / unknown |
| Detection rule and result | |
| False-positive observations | |
| Detection gap / proposed improvement | |
| Cleanup verification | |

Save the selected test description, execution result, raw event, SIEM query and rule outcome. Redact secrets and personal information before publishing.

## 12. Common Mistakes

- Confusing the test library with its PowerShell execution module.
- Running a technique without explicitly selecting a reviewed test.
- Assuming test numbers are stable across library revisions.
- Treating prerequisites as harmless or automatically trusted.
- Treating a successful command as proof of a successful detection.
- Filtering only by Event ID without checking the provider.
- Ignoring time zones and ingestion delays.
- Treating cleanup as a substitute for a disposable VM snapshot.

## References and Scope

Source material: personal notes from TryHackMe Atomic Red Team, pages 1–4 (module setup, test discovery, dependencies, selectors, custom inputs, cleanup and GUI). The detection-validation workflow, discovery example, SIEM queries, Sigma example and evidence template are additional material, not claims about completed lab tests.

- [Atomic Red Team documentation](https://www.atomicredteam.io/docs/atomic-red-team)
- [Invoke-AtomicRedTeam wiki](https://github.com/redcanaryco/invoke-atomicredteam/wiki)
- [Local test execution](https://github.com/redcanaryco/invoke-atomicredteam/wiki/Execute-Atomic-Tests-%28Local%29)
- [Custom arguments](https://github.com/redcanaryco/invoke-atomicredteam/wiki/Specify-Custom-Input-Arguments)
- [Cleanup](https://github.com/redcanaryco/invoke-atomicredteam/wiki/Cleanup-After-Executing-Atomic-Tests)
- [MITRE ATT&CK T1082](https://attack.mitre.org/techniques/T1082/)
- [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

Examples are reference material and have not been executed in a live lab. Verify local versions, test definitions and telemetry mappings before use.
