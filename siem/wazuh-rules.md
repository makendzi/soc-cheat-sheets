# Wazuh Rules & Decoders Cheat Sheet

A practical reference for writing, testing, and tuning custom detection rules in Wazuh.

**Scope:** Wazuh 4.x XML ruleset (the format used in the TryHackMe *Building Wazuh Rules* room). The examples use synthetic logs and illustrative rule IDs. Wazuh 5.x uses a different YAML-based detection workflow; do not assume these XML configurations are directly portable.

## Quick Reference

| Goal | Syntax / command |
|---|---|
| Write custom rules | `/var/ossec/etc/rules/local_rules.xml` |
| Write custom decoders | `/var/ossec/etc/decoders/local_decoder.xml` |
| Inspect built-in rules | `/var/ossec/ruleset/rules/` |
| Test a raw log | `sudo /var/ossec/bin/wazuh-logtest` |
| Validate manager ruleset | `sudo /var/ossec/bin/wazuh-analysisd -t` |
| Apply changes | `sudo systemctl restart wazuh-manager` |
| Read manager errors | `sudo tail -n 50 /var/ossec/logs/ossec.log` |
| Assign rule ID and severity | `<rule id="100100" level="7">` |
| Match a decoder | `<decoded_as>lab-web</decoded_as>` |
| Match a parent rule (current event) | `<if_sid>100100</if_sid>` |
| Match a parent group (current event) | `<if_group>group_name</if_group>` |
| Search raw log text | `<match>text</match>` |
| Match raw log with regex | `<regex type="pcre2">pattern</regex>` |
| Match a decoded dynamic field | `<field name="method" type="pcre2">^POST$</field>` |
| Match static fields | `<status>^401$</status>` or `<url>^/admin/login.php$</url>` (use PCRE2 and escape the dot for an exact URL) |
| Negate a condition | `negate="yes"` on a supported tag |
| Correlate repeated events | `frequency="3" timeframe="60"` + `<if_matched_sid>` |
| Correlate by source IP | `<same_srcip />` |
| Correlate by dynamic field | `<same_field>field_name</same_field>` |
| Match an IOC list | `<list field="srcip" lookup="address_match_key">etc/lists/lab-ioc-ip</list>` |
| Add MITRE ATT&CK | `<mitre><id>T1110</id></mitre>` |
| Include a decoded value in alert text | `$(srcip)` |
| Suppress a narrowly defined false positive | Child rule with `level="0"` |
| Replace an existing rule | Same ID + `overwrite="yes"` |

## 1. Rule-Writing Workflow

```text
Raw log -> Pre-decoding -> Decoder -> Decoded fields -> Rule -> Alert
```

1. Obtain one representative raw log and one benign comparison log.
2. Run `wazuh-logtest` and inspect the decoder, field names, and existing rule ID.
3. If fields are already decoded correctly, reuse the decoder; do not create another one.
4. Choose the parent rule or decoder, then add only the conditions needed for the detection.
5. Set a unique ID, appropriate severity, description, groups, and optional MITRE mapping.
6. Test matching and non-matching events. For correlation rules, replay multiple events in one session.
7. Validate the configuration, apply it on the manager, and check actual alerts.

> A decoder extracts values. A rule evaluates those values. An alert is not proof of compromise.

## 2. Anatomy of a Rule

```xml
<group name="custom,web,">
  <rule id="100100" level="0">
    <decoded_as>lab-web</decoded_as>
    <description>Lab web request</description>
  </rule>

  <rule id="100101" level="5">
    <if_sid>100100</if_sid>
    <field name="method" type="pcre2">^POST$</field>
    <url type="pcre2">^/admin/login\.php$</url>
    <status>^200$</status>
    <description>HTTP 200 on admin login endpoint from $(srcip)</description>
    <group>admin_access,</group>
  </rule>
</group>
```

| Element | What to write |
|---|---|
| `id` | A free custom ID; Wazuh recommends 100000–120000. Check for collisions. |
| `level` | Severity from 0 to 16. Level 0 is useful for grouping or suppression. |
| `decoded_as` | Exact decoder name from Phase 2 of logtest. |
| `if_sid` | ID of the rule that must match the same event first. |
| `if_group` | Group assigned by a rule matching the same event. |
| `field` | Exact dynamic field name from Phase 2, not necessarily its indexed name. |
| `description` | What was actually observed, optionally including decoded values. |
| `group` | Comma-separated labels for searching and organizing alerts. |
| `mitre` | Technique IDs supported by the observed behavior. |

Multiple different matching conditions in one rule are normally ANDed. Use regex alternatives for OR within a field, or separate rules for distinct branches. Repeating the same static tag can concatenate patterns rather than behave like independent conditions.

A POST to an admin login page returning 200 is not sufficient evidence of a successful login or use of stolen credentials. Confirm with application authentication logs before assigning T1078 (Valid Accounts).

## 3. Custom Decoders

The room uses a parent decoder and sibling blocks to parse a web log. This simplified single-block example extracts the same fields for the synthetic format below.

**Sample raw log:**

```text
29/Mar/2025 13:36:36 WEB example.test 192.0.2.10 "POST /admin/login.php HTTP/1.1" 200 512 "-" "Lab Browser/1.0"
```

Add to `local_decoder.xml` (do not replace unrelated decoders):

```xml
<decoder name="lab-web">
  <prematch type="pcre2">^\d+/\w+/\d+ \d+:\d+:\d+ WEB </prematch>
  <regex type="pcre2">^\S+ \S+ WEB (\S+) (\S+) "(\w+) (\S+) \S+" (\d+) (\d+) "([^"]*)" "([^"]*)"$</regex>
  <order>website,srcip,method,url,status,bytes,referer,useragent</order>
</decoder>
```

| Tag | Purpose |
|---|---|
| `decoder name` | Identifies the decoder. |
| `prematch` | Quickly selects logs of the expected format. |
| `regex` | Captures values using parentheses. |
| `order` | Maps capture groups to field names in the same order. |
| `parent` | Connects a child decoder to a parent decoder. |
| `offset="after_regex"` | Continues after a previous regex match; useful with sibling decoders. |
| `offset="after_prematch"` | Starts matching after the prematch portion. |

Expected Phase 2 values include `website=example.test`, `srcip=192.0.2.10`, `method=POST`, `url=/admin/login.php`, and `status=200`.

`srcip`, `url`, and `status` are Wazuh static fields; `website`, `method`, and `bytes` are dynamic fields in this example. Use the actual decoder output when choosing rule tags. For syslog-style events, pre-decoding may remove a header before your regex sees the message.

### Regex essentials (PCRE2)

| Pattern | Meaning |
|---|---|
| `^POST$` | Exact value |
| `(?i)whoami\.exe$` | Case-insensitive suffix |
| `(?:error|failed)` | Either alternative; non-capturing group |
| `\d+` | One or more digits |
| `\S+` | One or more non-whitespace characters |
| `([^\"]*)` | Capture characters until a quote |
| `\.` | Literal dot |

Explicitly use `type="pcre2"` when relying on PCRE2 syntax. OSRegex and OSMatch have different semantics. In XML text, escape `&` as `&amp;` and `<` as `&lt;`; a backslash is not an XML escape character.

## 4. Frequency-Based Detection (Repeated Login Failures)

Append these rules inside the same custom group from section 2. They reuse rule 100100 and the decoder above.

```xml
<rule id="100102" level="5">
  <if_sid>100100</if_sid>
  <field name="method" type="pcre2">^POST$</field>
  <url type="pcre2">^/admin/login\.php$</url>
  <status>^401$</status>
  <description>Admin endpoint returned HTTP 401 from $(srcip)</description>
  <group>authentication_failed,</group>
</rule>

<rule id="100103" level="10" frequency="3" timeframe="60">
  <if_matched_sid>100102</if_matched_sid>
  <same_srcip />
  <description>Repeated admin endpoint authentication failures from $(srcip)</description>
  <mitre><id>T1110</id></mitre>
  <group>authentication_failures,</group>
</rule>
```

- `if_sid` checks a rule on the current event; `if_matched_sid` references recent matches for correlation.
- `frequency="3" timeframe="60"` is intended to alert on three matching events within 60 seconds. Confirm the trigger in your installed version.
- `same_srcip` keeps the source IP consistent. For dynamic fields use `same_field` instead, e.g. `<same_field>win.eventdata.ipAddress</same_field>` when that field exists.
- The historical source rule must have a nonzero level. Level-0 events are discarded for `if_matched_sid`; use `<options>no_log</options>` on a nonzero rule if intermediate alerts should not be logged, and test the correlation.
- By default frequency correlation is scoped to the same agent. Do not assume it correlates every endpoint globally.

The T1110 mapping represents suspected brute force, not proof: repeated 401s may also be caused by stale credentials or automation.

## 5. IOC Matching with CDB Lists

For a known-bad source IP watchlist, use a CDB lookup rather than a long regex.

Create `/var/ossec/etc/lists/lab-ioc-ip` with example entries (documentation-only addresses):

```text
198.51.100.10:lab-test
203.0.113.20:lab-test
```

Add the following entry to the existing `<ruleset>` block in `/var/ossec/etc/ossec.conf`:

```xml
<list>etc/lists/lab-ioc-ip</list>
```

Add the rule inside your custom group:

```xml
<rule id="100104" level="10">
  <if_sid>100100</if_sid>
  <list field="srcip" lookup="address_match_key">etc/lists/lab-ioc-ip</list>
  <description>Web request from watchlisted IP $(srcip)</description>
  <group>ioc_match,</group>
</rule>
```

| Lookup | Use |
|---|---|
| `match_key` | Exact non-IP key exists (e.g. hash or domain). |
| `address_match_key` | IP address lookup. |
| `not_match_key` | Non-IP key is absent. |
| `match_key_value` | Key exists and associated value matches `check_value`. |

Restart the manager after adding or changing CDB lists. A match is an intelligence lead; check IOC freshness and context. Do not assign a C2 technique based solely on a watchlist hit. Test this rule separately if it competes with the web authentication rules for the final match.

## 6. Windows / Sysmon Detection Template

For a Windows Event Channel deployment, first paste an actual Sysmon Event ID 1 raw event into logtest. Identify the existing rule ID, group, and decoded fields. Wazuh commonly uses fields such as `win.system.eventID` and `win.eventdata.image` (not the same names as Elastic ECS).

Example child rule using a placeholder parent ID **REPLACE_PARENT_ID**; substitute the actual ID before loading:

```xml
<group name="custom,windows,sysmon,">
  <rule id="100110" level="5">
    <if_sid>REPLACE_PARENT_ID</if_sid>
    <field name="win.system.eventID">^1$</field>
    <field name="win.eventdata.image" type="pcre2">(?i)(?:^|\\)whoami\.exe$</field>
    <description>Whoami process execution: $(win.eventdata.image)</description>
    <mitre><id>T1033</id></mitre>
    <group>discovery,</group>
  </rule>
</group>
```

The room uses `sysmon.image` and a custom parent group; adapt to your own decoder. `whoami.exe` is also legitimate administrative activity: correlate with parent process, user, host, and other discovery commands before escalation.

## 7. False Positives and Fine-Tuning

Prefer precise positive conditions and a sensible severity before introducing exclusions. The room demonstrates level-0 child rules and `overwrite="yes"`.

- A level-0 child can suppress a specific approved benign event; scope it narrowly to validated context, record the reason and review date, and test that suspicious variants still alert. Do not suppress a whole process or log source just because it is noisy.
- For a built-in rule, copy the complete original rule into a custom file under `etc/rules/`, retain its ID, set `overwrite="yes"`, and change only the required fields. Do not edit shipped rules directly.
- An overwrite cannot replace `if_sid`, `if_group`, `if_level`, `if_matched_sid`, or `if_matched_group`; the original dependency remains. Use a new child rule if different logic is required.
- Back up changes and retest related child and correlation rules. Review exclusions after upgrades.

## 8. Test Before Deployment

On the **manager**, not the monitored endpoint:

```bash
sudo /var/ossec/bin/wazuh-logtest
```

Paste the synthetic sample from section 3 and examine:

| Phase | Check |
|---|---|
| 1 — Pre-decoding | Full event, timestamp, hostname, program name if available. |
| 2 — Decoding | Correct decoder and exact field names/values. |
| 3 — Filtering | Expected final rule ID, severity, description, and firedtimes. |

Test the base web rules (sections 2–4) before adding the optional CDB or Sysmon rules:

| Test | Expected outcome |
|---|---|
| Original POST /admin/login.php, 200 | 100101 |
| Change POST to GET | No 100101; base 100100 |
| Change status to 401 | 100102 on an isolated event |
| Paste the same 401 event three times within 60s in a fresh session | 100103 on the intended threshold |
| Repeat with three distinct source IPs in a fresh session | No same-IP correlation alert |
| Change path to /index.php | No admin-endpoint alert |

Use a new logtest session after editing rules and between independent correlation test cases. Then validate and apply:

```bash
sudo /var/ossec/bin/wazuh-analysisd -t
# Only proceed if the validation succeeds.
sudo systemctl restart wazuh-manager
sudo systemctl status wazuh-manager --no-pager
sudo tail -n 50 /var/ossec/logs/ossec.log
```

Check real alerts in the dashboard or `/var/ossec/logs/alerts/alerts.json` if JSON alert logging is enabled. Logtest alone does not verify agent collection or indexing. Do not restart a production manager without change approval.

## 9. Troubleshooting

| Problem | Check first |
|---|---|
| Decoder not matched | Prematch, actual raw message after pre-decoding, regex type. |
| Wrong decoded values | Capture groups versus `order`; escaped characters. |
| Rule never matches | Phase 2 field name, parent rule, case sensitivity, regex anchors. |
| Frequency rule never fires | Nonzero source-rule level, same test session, timeframe, correlation field and agent. |
| CDB rule does not match | List registration, key format, lookup type, restart. |
| Unexpected final rule | Competing children, grouping and rule evaluation; test independently. |
| Logtest works, dashboard is empty | Manager restart, alert level threshold, agent ingestion, indexer and time filter. |
| Too many alerts | Narrow conditions, tune severity, establish a baseline before exclusions. |

## References & Scope

- Primary notes: TryHackMe — *Building Wazuh Rules*, pages 1–2 (decoders), 3–4 (rules and CDB), 5 (frequency), 6 (exclusions and overwrites).
- [Wazuh 4.14 — Rules syntax](https://documentation.wazuh.com/4.14/user-manual/ruleset/ruleset-xml-syntax/rules.html)
- [Wazuh 4.14 — Decoder syntax](https://documentation.wazuh.com/4.14/user-manual/ruleset/ruleset-xml-syntax/decoders.html)
- [Wazuh 4.14 — Custom rules](https://documentation.wazuh.com/4.14/user-manual/ruleset/rules/custom.html)
- [Wazuh 4.14 — Testing decoders and rules](https://documentation.wazuh.com/4.14/user-manual/ruleset/testing.html)
- [Wazuh 4.14 — CDB lists](https://documentation.wazuh.com/4.14/user-manual/ruleset/cdb-list.html)

The simplified decoder, synthetic test data, custom IDs, severity choices, deployment checklist, and troubleshooting examples are additions to the room notes. XML and the sample regex were checked locally; actual matching and alert generation must be validated on a Wazuh manager.
