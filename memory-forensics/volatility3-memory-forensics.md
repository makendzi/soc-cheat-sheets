# Volatility 3 — Memory Forensics Cheat Sheet

A practical Windows memory investigation reference for SOC analysts and DFIR learners. Use it to move from an unknown memory image to a defensible set of findings.

## Quick Reference

Examples assume a Volatility 3 source checkout and an acquired Windows image named `memory.raw`. Replace the filename and example PID with your own values. An installed CLI may use `vol` instead of `python3 vol.py`.

| Investigation goal | Plugin / command arguments after `python3 vol.py -f memory.raw` | Key evidence |
|---|---|---|
| Identify operating system | `windows.info` | Kernel, architecture, system time |
| List processes | `windows.pslist` | PID, PPID, image, timestamps |
| Scan for process objects | `windows.psscan` | Residual or potentially unlinked processes |
| Reconstruct process hierarchy | `windows.pstree` | Parent-child relationships |
| Inspect command lines | `windows.cmdline --pid 1234` | Arguments and paths |
| Find network endpoints | `windows.netscan` | Local/remote endpoints, PID, state |
| Inspect network tables | `windows.netstat` | Network objects from supported structures |
| Enumerate loaded DLLs | `windows.dlllist --pid 1234` | DLL names and paths |
| Inspect virtual memory regions | `windows.vadinfo --pid 1234` | Addresses, protections, mapped files |
| Hunt potential injection | `windows.malware.malfind --pid 1234` | Suspicious memory regions |
| Scan process memory with YARA | `windows.vadyarascan --pid 1234 --yara-file hunt.yar` | Rule matches and offsets |
| List kernel modules | `windows.modules` | Loaded kernel images |
| Scan driver objects | `windows.driverscan` | Driver object names and addresses |
| Inspect system service table | `windows.ssdt` | Service entries and owning modules |
| Find file objects | `windows.filescan` | File names and object offsets |
| Extract cached file content | `windows.dumpfiles --pid 1234` | Recoverable file-backed data |
| Inspect open objects | `windows.handles --pid 1234` | Files, registry keys, mutexes and other handles |
| Inspect Windows services | `windows.svcscan` | Service names, states and associated details |

> Plugin names and options vary across releases. Recent Volatility 3 versions expose `windows.malware.malfind`; older labs commonly use `windows.malfind`. Run `python3 vol.py -h` and the selected plugin's `-h` before using version-sensitive examples.

## 1. Investigation workflow

```text
Preserve evidence → Identify OS → Process inventory → Process tree
 → Command lines and network endpoints → DLLs and memory regions
 → Targeted extraction / static analysis → Correlation and reporting
```

Start broad, then narrow the search using a PID, process name, timestamp, endpoint or file path. Do not start by dumping every process or assuming an unusual filename is malicious.

### Evidence preparation

Work on an authorized copy in an isolated analysis environment. Memory images can contain passwords, tokens and personal data. Do not upload images or recovered artifacts to public services.

```bash
mkdir -p results extracted
sha256sum memory.raw > results/image.sha256
python3 vol.py -h
python3 vol.py -f memory.raw windows.info > results/info.txt
```

Record the acquisition time, source host, image hash, tool version and commands used. Do not execute extracted programs.

### CLI syntax

```bash
python3 vol.py -f memory.raw -r csv windows.pslist > results/pslist.csv
python3 vol.py -f memory.raw windows.cmdline --pid 1234
python3 vol.py -f memory.raw windows.cmdline -h
```

| Argument | Meaning |
|---|---|
| `-f` | Input memory image |
| `-r csv` | CSV renderer (global option) |
| `-o extracted` | Directory for plugin-generated files (global option) |
| `--pid` | Process filter on plugins that support it |
| `--dump` | Extraction option on selected plugins; not universal |
| `-h` | Help; after a plugin name, inspect that plugin's options |

Volatility 3 uses symbol tables and automagic rather than Volatility 2's `--profile` workflow. Windows symbols may need to be obtained or cached before analysis. Missing requirements are not evidence of malware.

## 2. Process analysis

```bash
python3 vol.py -f memory.raw windows.pslist
python3 vol.py -f memory.raw windows.psscan
python3 vol.py -f memory.raw windows.pstree
```

- `pslist`: inspect processes represented in the active process list.
- `psscan`: scan memory for process objects, potentially including terminated or unlinked objects.
- `pstree`: visualize process ancestry using recorded parent process identifiers.

Compare PID, PPID, creation/exit times, image name and available object offsets. PID reuse, terminated parents, stale objects and acquisition inconsistencies can produce misleading relationships.

### What to investigate

| Observation | Follow-up |
|---|---|
| Office application with a command shell child | Inspect command line and timestamps |
| System-like executable with unusual parent | Check image path, DLLs and other telemetry |
| Process present only in `psscan` | Check exit time and object consistency; do not immediately call it a rootkit |
| Multiple processes with the same name | Compare PID, session, parent and creation time |

```bash
python3 vol.py -f memory.raw windows.cmdline --pid 1234
python3 vol.py -f memory.raw windows.dlllist --pid 1234
python3 vol.py -f memory.raw windows.handles --pid 1234
```

Command lines may be missing, incomplete or manipulated. Correlate with Sysmon Event ID 1, Security Event ID 4688 and PowerShell 4104 where available.

## 3. Network investigation

```bash
python3 vol.py -f memory.raw windows.netscan
python3 vol.py -f memory.raw windows.netstat
```

Inspect protocol, local and foreign addresses/ports, state, owning PID and available timestamps. Pivot from an unusual endpoint to its owner in the process inventory.

A socket is not proof of C2, exfiltration or successful data transfer. A memory image is not a PCAP: connection records generally do not supply a complete packet history. `netscan` can recover residual structures; `netstat` depends on supported kernel network structures. Results can differ or be incomplete.

Correlate with firewall, DNS, proxy, EDR and Sysmon Event ID 3/22 records. Do not contact suspicious infrastructure to test it.

## 4. DLL and memory-region analysis

```bash
python3 vol.py -f memory.raw windows.dlllist --pid 1234
python3 vol.py -f memory.raw windows.vadinfo --pid 1234
python3 vol.py -f memory.raw windows.malware.malfind --pid 1234
```

VAD (Virtual Address Descriptor) information helps describe a process's virtual address ranges and their backing/protection characteristics. `malfind` highlights regions that satisfy injection-oriented heuristics; it is not a definitive malware classifier.

Investigate executable private memory, unusual mapped paths and PE-like headers in unexpected locations. A region starting with `MZ` may contain a PE image, but the two bytes alone are insufficient to establish that it is malicious or even a complete executable.

Legitimate JIT runtimes, browsers and security products can allocate executable memory. Not every injection technique is visible to `malfind`. Record the PID, virtual address, protection, region size and contextual evidence before making a finding.

## 5. YARA-assisted memory hunting

Example rule for a harmless training marker:

```yara
rule Training_Memory_Marker
{
    meta:
        description = "Demonstration only; not a malware signature"
    strings:
        $marker = "DFIR_TRAINING_MARKER_2026" ascii wide
    condition:
        $marker
}
```

Save as `hunt.yar`, then check the plugin help:

```bash
python3 vol.py -f memory.raw windows.vadyarascan -h
python3 vol.py -f memory.raw windows.vadyarascan --pid 1234 --yara-file hunt.yar
```

Use a trusted, relevant rule for an actual investigation. Record the rule name, process, match offset and rule provenance. A match can identify a useful lead but does not independently establish execution or compromise. The older `windows.yarascan` spelling in some training material should not be assumed to exist in current releases; check the installed plugin list.

## 6. Kernel and driver investigation

```bash
python3 vol.py -f memory.raw windows.modules
python3 vol.py -f memory.raw windows.driverscan
python3 vol.py -f memory.raw windows.ssdt
```

| Plugin | Investigation purpose |
|---|---|
| `modules` | Review loaded kernel modules and their ranges |
| `driverscan` | Discover driver objects, including possible residual objects |
| `ssdt` | Inspect system service table entries and module associations |
| `modscan` | Scan for kernel module objects |
| `callbacks` | Inspect registered kernel callbacks |
| `driverirp` | Review driver dispatch routines |

The last three plugins are advanced follow-ups; inspect local help for availability and arguments. Compare addresses, module ownership, expected drivers and endpoint telemetry. A driver object is not automatically a loaded malicious driver. A callback or unusual SSDT association is a lead, not proof of a rootkit.

## 7. Recovering artifacts for static analysis

```bash
python3 vol.py -f memory.raw windows.filescan > results/filescan.txt
python3 vol.py -f memory.raw -o extracted windows.dumpfiles --pid 1234
```

Use targeted extraction where possible. `dumpfiles` recovers available file-backed cached data, not a guaranteed complete disk file or full process address space. Inspect its help for address-specific options and distinguish virtual from physical offsets.

For potential injected regions, the current `malfind` plugin supports extraction in compatible releases; verify locally before use:

```bash
python3 vol.py -f memory.raw windows.malware.malfind -h
python3 vol.py -f memory.raw -o extracted windows.malware.malfind --pid 1234 --dump
```

Static inspection of an extracted artifact (replace the example filename):

```bash
file extracted/sample.bin
sha256sum extracted/sample.bin
strings -a -n 6 extracted/sample.bin | less
```

`strings -a` scans the entire file; `-n 6` sets the minimum printable sequence length. Strings are leads, not proof that the corresponding code was executed. Recovered data may be sparse, truncated or different from the original on-disk executable. Label hashes as hashes of the recovered artifact.

## 8. Practical investigation playbooks

### A. Unknown suspicious process

1. Run `info`, `pslist`, `psscan` and `pstree`.
2. Select a suspicious PID based on ancestry, timestamps or a known alert.
3. Review `cmdline`, `dlllist`, `handles` and `vadinfo` for that PID.
4. Check `netscan` for related network objects.
5. Use `malfind` or a relevant YARA rule if injection is suspected.
6. Correlate with independent endpoint logs before writing a conclusion.

### B. Possible command-and-control activity

1. Identify unusual foreign endpoints in `netscan`.
2. Map each endpoint to its owning PID and process creation time.
3. Inspect the command line and ancestry.
4. Compare with DNS/proxy records and known legitimate application behavior.
5. Report the observed endpoint separately from the inferred purpose of the connection.

### C. Suspected hidden process or kernel compromise

1. Compare `pslist` and `psscan`, including exit times.
2. Inspect relevant process memory if the object is still readable.
3. Compare `modules`, `modscan`, `driverscan` and, when appropriate, `ssdt` or `callbacks`.
4. Validate unexpected structures against independent evidence and the OS version.

### D. Suspicious executable recovered from memory

1. Identify the process or file object responsible for the lead.
2. Extract only relevant available data into an isolated folder.
3. Record the extraction method, offset/PID, size and SHA-256.
4. Inspect the file type and printable strings without executing it.
5. Compare against trusted intelligence and related endpoint events.

## 9. Troubleshooting and common mistakes

| Problem | What to check |
|---|---|
| Plugin not recognized | List plugins with `-h`; check namespace and version |
| Unsatisfied kernel/symbol requirements | Image format, OS support, image completeness, symbol cache and network access policy |
| No results from a plugin | Try complementary plugins; verify support and filters; absence of evidence is not proof of absence |
| Invalid PID | Use the PID from this image, not the current analysis machine |
| Empty extracted file | Relevant pages may be absent or unavailable |
| CSV contains unexpected text | Check renderer option placement and separate diagnostic output |
| Suspicious RWX memory | Check legitimate runtime behavior and supporting evidence |
| `psscan` has more entries | Consider terminated objects, stale allocations and acquisition effects |
| Network connection has no matching process | Consider terminated processes, incomplete memory or stale objects |
| Applying Windows plugins to Linux | Use OS-specific plugins and matching symbols; this guide focuses on Windows |

## 10. Investigation notes template

| Field | Record |
|---|---|
| Evidence identifier / SHA-256 | |
| Source host / OS / acquisition time | |
| Volatility version / plugin | |
| PID / PPID / image name | |
| Relevant timestamps and timezone | |
| Command line / endpoint / memory address | |
| Observed evidence | |
| Interpretation and confidence | |
| Alternative explanation | |
| Corroboration / next action | |

A good finding separates the observation from the interpretation. Example: "PID 1234 owns a suspicious network endpoint and contains an executable private region; possible injected network-capable code, pending corroboration." Do not turn a hypothesis into a confirmed incident without sufficient evidence.

## 11. Practice checklist

- [ ] Identify the OS and preserve the image hash.
- [ ] Compare active and scanned process inventories.
- [ ] Identify suspicious parent-child relationships.
- [ ] Investigate one PID using command line, DLL and memory-region plugins.
- [ ] Correlate network endpoints with processes.
- [ ] Explain at least one plausible false positive.
- [ ] Record findings and limitations without exposing sensitive data.

## References and scope

- TryHackMe — Volatility room (training notes, pages 13–16 of the supplied study compilation): foundational plugin workflow, process/network analysis, DLLs, injection and kernel investigation.
- [Volatility 3 official documentation](https://volatility3.readthedocs.io/en/stable/)
- [Official Windows plugin reference](https://volatility3.readthedocs.io/en/stable/volatility3.plugins.windows.html)
- [Current malware plugin reference](https://volatility3.readthedocs.io/en/latest/volatility3.plugins.windows.malware.html)
- [Volatility 3 source repository](https://github.com/volatilityfoundation/volatility3)

The evidence-preservation workflow, targeted extraction examples, interpretation guidance and practice playbooks are supplemental material added to the training notes. Commands are documentation-aligned examples, not results from an executed memory-image lab. Verify plugin options against the installed release.
