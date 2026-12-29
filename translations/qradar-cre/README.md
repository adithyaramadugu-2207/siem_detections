# QRadar Custom Rules Engine setup

The [CRE inventory](../cre.csv) contains the 29 families without standalone Ariel correlations. Each YAML file is a **Rule Wizard worksheet** with exact building-block predicates and event-rule parameters. It is not an IBM Content Management Tool package or an API payload. Create the objects on the target console, then export the verified objects and dependencies using [IBM's Content Management Tool](https://www.ibm.com/support/pages/qradar-best-practices-when-using-content-management-tool-export-custom-data).

| Mode | Families | Disposition |
| --- | ---: | --- |
| sequence | 12 | Ten ordered sequences and two pairs with both arrival directions. Test receipt-time behavior before enabling alerts. |
| confirm | 17 | CRE produces investigation leads. Replay the original collector independently for final decisions. |

## Prepare telemetry

Use one isolated domain per tenant, consistent event IDs and normalized whole-second timestamps. Deduplicate immutable event IDs before ingestion, disable event coalescing for these feeds and preserve d_body. A CRE occurrence counter counts received records. It cannot deduplicate retries. Use Global event rules across Event Processors with Domain ID in every same-property list. If your console cannot group on Domain ID, use a separate domain-filtered copy of every block, rule and reference set per tenant.

Load [projected properties](../fields.csv) and enable extraction for use in rules. For keys beginning with d_cre_, define text custom properties of exactly those names. Use the role-to-field mappings under properties, or run the optional stateless projection on the original JSON lines before forwarding.

```sh
python translations/events.py normalize --cre < source.jsonl > qradar.jsonl
```

For example, [synthetic identity access](ai-ml-threats/ai_synthetic_identity_rapid_sensitive_access.yaml) groups the created target account and the later acting principal under the same property. The projector never computes thresholds. Missing keys do not match. If overlapping roles provide conflicting values, the projector omits that key and marks d_cre_ambiguous. Monitor those records and include them in independent replay.

## Enter the rules

1. Follow [IBM's custom rule instructions](https://www.ibm.com/docs/en/qradar-on-cloud?topic=rules-creating-custom-rule). Create each named event building block first. Select the AQL filter test and paste just the YAML aql_filter value, without the field label, SELECT or WHERE. Check the expression against a matched and a nonmatching record in Log Activity.
2. Create a separate disabled Global event rule for each event_rules item. For sequence, choose the stateful sequence test that counts matches of one rule after another with the same properties. Select **match** as the counted block and **after** as the earlier block. Set at_least, minutes and all same_properties exactly. Do not put a current-event-only filter before the sequence that prevents it seeing the anchor. For two-way matches use separate rules, then deduplicate the responses.
3. For frequency, use the stateful test counting matches of the specified building block with the same properties in the configured minutes. If different_property is present, choose the variant counting different values of that property. Independent tests are separate leads, not a combined verdict.
4. For matches, select the specified building block. Create the named domain-isolated text [reference set](https://www.ibm.com/docs/en/qradar-on-cloud?topic=overview-adding-editing-deleting-reference-sets) first. Add the specified property on every match and refresh expiry from last seen. For reference_miss, match the login block and negate membership of the given property in that same set. Warm the set for at least the TTL before testing. Misses caused by ingestion outages or expiry timing require investigation.
5. record_match means observe matches in a test environment. Leave offense creation, notifications and automated actions off. Enable the reference writer before its dependent lookup. Check the source rule severity, suppression, mappings and data ownership before production promotion.

## Acceptance and replay

For [Bedrock](ai-ml-threats/ai_bedrock_discovery_then_inference.yaml), replay discovery followed by 50 distinct inference events from the same user and IP within ten minutes. Repeat with 49 events, reversed order, a different IP, a different domain and a late event. Only the first should qualify. Repeat boundary and duplicate tests for each deployed rule.

CRE observes arrival order. The source engine uses event timestamps, distinct IDs, strict ordering and explicit window boundaries. Same-second ties, reordered delivery, restarts, repeated anchors and late data can differ. Keep the original collector running independently until parity is established. For confirm families always run the listed collector and finish command on complete, time-sorted, single-tenant exports. Never restrict replay to CRE hits. Provide a complete epoch-second watermark when requested. The four IdP absence checks need both the full lookback and the subsequent grace interval.

The 17 confirmation cases include four missing-IdP checks, three cross-event inequalities, three one-sided partitions, four combined-threshold checks, two three-role patterns and one UTC cadence check. See replay_reason for the exact gap. Retain the reducer when a console lacks any required test or property.
