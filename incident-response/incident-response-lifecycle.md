# Incident Response Lifecycle Cheat Sheet

Based on the classical NIST SP 800-61 Rev. 2 model.

## 1. Preparation

Ensure the organization is ready to respond to incidents.

| Component | Purpose |
|---|---|
| IR Plan | Roles, responsibilities and escalation paths |
| Playbooks | Procedures for specific incident types |
| Communication Plan | Who to contact, when and how |
| Asset Inventory | Identify affected assets and their criticality |
| Chain of Custody | Track evidence handling |
| Ticketing System | Document findings, actions and decisions |

### Essential Tools

| Tool | Purpose |
|---|---|
| SIEM | Log correlation and alerting |
| EDR | Endpoint detection, investigation and isolation |
| IDS/IPS | Network threat detection and prevention |
| DLP | Detect and prevent data leakage |
| TIP | Threat intelligence and IOC enrichment |
| Forensic Tools | Disk, memory and network analysis |

## 2. Detection and Analysis

### SOC Triage Checklist

- [ ] Validate the alert: true positive or false positive?
- [ ] Identify affected users, hosts and applications.
- [ ] Determine the initial access vector.
- [ ] Correlate endpoint, network and identity logs.
- [ ] Identify IOCs and related activity.
- [ ] Determine the scope and potential business impact.
- [ ] Build an incident timeline (UTC).
- [ ] Assign severity and escalate according to the playbook.

### Common Log Sources

| Source | Investigate |
|---|---|
| Windows/Sysmon | Processes, authentication, registry changes |
| Firewall/IDS/IPS | Connections and suspicious traffic |
| DNS/Proxy | Domains, URLs and outbound requests |
| VPN | Remote access and authentication |
| EDR | Endpoint activity and detections |
| Cloud/Identity | Sign-ins, permissions and account activity |
| Email | Phishing, delivery and mailbox activity |

### Microsoft 365 Investigation

| Log Source | Key Information |
|---|---|
| Entra ID Sign-in Logs | User, IP, location, application, authentication result |
| Message Trace | Sender, recipient, subject, delivery status |
| Unified Audit Log | Operation, user, client IP, affected object |

Common audit operations:

- `New-InboxRule` - mailbox rule creation.
- `FileDownloaded` - file download.
- `SharingInvitationCreated` - external sharing invitation.

Correlate these events with suspicious sign-ins and legitimate user activity.

### Common IOCs

- IP addresses, domains and URLs.
- Email addresses and file hashes.
- Suspicious filenames and file paths.
- Compromised accounts and malicious configurations.

An IOC match alone does not always confirm compromise.

### Severity Assessment

| Severity | Example |
|---|---|
| Critical | Active ransomware or major data breach |
| High | Confirmed account or endpoint compromise |
| Medium | Suspicious activity requiring investigation |
| Low | Limited-risk security event |

Follow organizational severity criteria and SLAs.

## 3. Containment, Eradication and Recovery

### Containment - Stop the Damage

- Isolate affected endpoints.
- Disable compromised accounts.
- Revoke active sessions and tokens.
- Block confirmed malicious indicators.
- Preserve relevant evidence.

| Strategy | Description |
|---|---|
| Full Isolation | Immediately restrict affected systems or accounts |
| Controlled Isolation | Restrict and monitor activity under an approved IR plan |

Active damage takes priority over additional intelligence gathering.

### Eradication - Remove the Threat

- Confirm the scope of compromise.
- Remove malware and persistence mechanisms.
- Reset compromised credentials.
- Revoke unauthorized OAuth permissions.
- Remove malicious mailbox rules and external shares.
- Patch vulnerabilities and correct misconfigurations.
- Verify that no additional compromised assets remain.

### Recovery - Restore Operations

- Restore systems from verified clean backups when needed.
- Enforce MFA and appropriate access controls.
- Re-enable accounts and systems after validation.
- Monitor for recurring malicious activity.
- Confirm normal business operations.

## 4. Post-Incident Activity

### Lessons Learned

- What happened and what was the root cause?
- Could the incident have been detected earlier?
- Which security controls failed?
- What worked or failed during the response?
- What changes would prevent recurrence?

Assign remediation owners and deadlines.

### Incident Reporting

| Executive Summary | Technical Summary |
|---|---|
| What happened | Detailed incident timeline |
| Business impact | IOCs and MITRE ATT&CK techniques |
| Response outcome | Log evidence and investigation findings |
| Prevention measures | Root causes and detection gaps |

## SOC Incident Ticket Template

```text
Incident ID:
Detection Time (UTC):
Alert Name:
Severity:
Status:
Affected Users/Hosts:
Summary:
Evidence and IOCs:
Timeline:
Scope and Impact:
Actions Taken:
Escalation / Next Steps:
```

## Evidence Handling Rules

- Preserve original evidence; analyze copies when possible.
- Record timestamps, sources and collection methods.
- Calculate hashes for collected forensic files.
- Maintain chain of custody.
- Separate confirmed facts from assumptions.
- Document every response action.
- Do not perform disruptive actions without authorization.

## Additional Microsoft 365 Tools

| Tool | Purpose |
|---|---|
| Hawk | Microsoft 365 forensic data collection |
| Sparrow | Microsoft 365 and Azure compromise investigation |
| Microsoft Secure Score | Identify security posture gaps |

## References

- NIST SP 800-61 Rev. 2 - Classical Incident Response Lifecycle.
- NIST SP 800-61 Rev. 3 - Current incident response guidance.
- TryHackMe - Incident Response Lifecycle module.
