# Snort Detection Engineering Cheat Sheet

Practical reference for developing, testing and tuning Snort 3 detection rules.

## 1. Rule Anatomy

```snort
alert tcp $HOME_NET any -> $EXTERNAL_NET 80 (
    msg:"Outbound HTTP request";
    flow:to_server,established;
    http_method;
    content:"GET";
    sid:1000001;
    rev:1;
)
```

| Component | Purpose |
|---|---|
| `alert` | Generate an alert |
| `$HOME_NET` | Protected network |
| `$EXTERNAL_NET` | External network |
| `->` | Traffic direction |
| `msg` | Alert description |
| `flow` | Connection direction and state |
| `sid` | Unique signature identifier |
| `rev` | Rule revision |
| `classtype` | Alert classification |
| `reference` | Supporting documentation |

## 2. Content Matching

| Option | Purpose |
|---|---|
| `content` | Match specific content |
| `nocase` | Case-insensitive matching |
| `depth` | Limit the search range |
| `offset` | Set the starting search position |
| `distance` | Relative starting position after a previous match |
| `within` | Relative search limit |
| `pcre` | Regular expression matching |
| `fast_pattern` | Select content for fast-pattern matching |

### HTTP Sticky Buffers

| Buffer | Inspected Data |
|---|---|
| `http_method` | HTTP method |
| `http_uri` | Request URI |
| `http_header` | HTTP headers |
| `http_client_body` | Request body |
| `http_stat_code` | Response status code |

Prefer protocol-specific buffers over unrestricted payload matching.

## 3. Flow Direction

| Option | Meaning |
|---|---|
| `to_server` | Client-to-server traffic |
| `to_client` | Server-to-client traffic |
| `established` | Established connection |
| `stateless` | Match regardless of connection state |

Correct flow restrictions improve detection accuracy.

## 4. Detection Filters and Suppression

| Mechanism | Purpose |
|---|---|
| `detection_filter` | Alert based on repeated rule matches within a time window |
| `track by_src` | Track matches by source IP |
| `track by_dst` | Track matches by destination IP |
| Suppression | Reduce alerts from verified benign activity |

Use historical traffic baselines before selecting thresholds.

Suppression should be narrowly scoped, documented, approved and periodically reviewed. Suppressing an alert does not eliminate the underlying activity.

## 5. Testing Rules Against PCAPs

### Validate Configuration

```bash
snort -T -c snort.lua -R custom.rules
```

### Run Detection

```bash
snort -c snort.lua -R custom.rules \
  -r capture.pcap -A alert_fast -q
```

### Testing Checklist

| Test | Expected Result |
|---|---|
| Syntax validation | No configuration errors |
| Positive test | Expected malicious test traffic triggers an alert |
| Negative test | Benign traffic does not trigger an alert |
| Regression test | Existing detections remain functional |
| Performance test | Acceptable resource consumption |

Never validate a detection using only malicious traffic.

## 6. Signature vs Behavioral Detection

| Signature-Based | Behavior-Based |
|---|---|
| Known IPs, domains or content | Suspicious activity patterns |
| Usually more specific | Potentially broader coverage |
| Requires IOC maintenance | Requires baseline and threshold tuning |
| Useful for known threats | Useful for identifying related or previously unseen activity |

Combine both approaches where appropriate.

## 7. IOC Lifecycle

1. Collect indicators from trusted sources.
2. Validate relevance, confidence and freshness.
3. Check for shared infrastructure and legitimate usage.
4. Add validated indicators to detection or reputation lists.
5. Monitor alerts and investigate matches.
6. Review and remove outdated indicators.

Record the source, confidence, creation date and review date.

## 8. Detection Engineering Workflow

1. Define the threat behavior to detect.
2. Identify available network telemetry.
3. Select reliable detection characteristics.
4. Create the detection rule.
5. Validate syntax.
6. Test against malicious and benign captures.
7. Investigate false positives and false negatives.
8. Review performance.
9. Document and deploy through an approved process.
10. Monitor and maintain the detection.

## 9. Rule Documentation

```text
Rule Name:
SID / Revision:
Detection Objective:
MITRE ATT&CK:
Required Telemetry:
Expected False Positives:
Test Results:
Limitations:
Owner:
Last Review:
```

## 10. Common Mistakes

- Creating overly broad content matches.
- Using IP reputation as definitive evidence of compromise.
- Ignoring encrypted traffic limitations.
- Selecting thresholds without a traffic baseline.
- Suppressing alerts without investigating their cause.
- Testing exclusively against malicious captures.
- Deploying rules without documenting their limitations.
- Keeping outdated IOCs indefinitely.

## References

- Snort 3 Rule Writing Guide.
- TryHackMe - Detection Engineering With Snort.
- MITRE ATT&CK.
