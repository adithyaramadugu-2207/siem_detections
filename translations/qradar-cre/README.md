# QRadar Custom Rules Engine setup

The [CRE inventory](../cre.csv) contains the 29 families without standalone Ariel correlations. Each YAML file is a **Rule Wizard worksheet** with exact building-block predicates and event-rule parameters. It is not an IBM Content Management Tool package or an API payload. Create the objects on the target console, then export the verified objects and dependencies using [IBM's Content Management Tool](https://www.ibm.com/support/pages/qradar-best-practices-when-using-content-management-tool-export-custom-data).

| Mode | Families | Disposition |
| --- | ---: | --- |
| sequence | 12 | Ten ordered sequences and two pairs with both arrival directions. Test receipt-time behavior before enabling alerts. |
| counter | 6 | Independent distinct-value counters evaluated on the same event. Verify your console supports sustained counter matches. |
| confirm | 11 | CRE produces investigation leads. Replay the original collector independently for final decisions. |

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
3. For frequency_any and all_on_event, follow the [counter deployment instructions](#counter-deployment). Build preceding rules before dependent sequences and final tests.
4. For matches, select the specified building block. Create the named domain-isolated text [reference set](https://www.ibm.com/docs/en/qradar-on-cloud?topic=overview-adding-editing-deleting-reference-sets) first. Add the specified property on every match and refresh expiry from last seen. For reference_miss, match the login block and negate membership of the given property in that same set. Warm the set for at least the TTL before testing. Misses caused by ingestion outages or expiry timing require investigation.
5. record_match means observe matches in a test environment. Leave offense creation, notifications and automated actions off. Enable the reference writer before its dependent lookup. Check the source rule severity, suppression, mappings and data ownership before production promotion.

## Acceptance and replay

For [Bedrock](ai-ml-threats/ai_bedrock_discovery_then_inference.yaml), replay discovery followed by 50 distinct inference events from the same user and IP within ten minutes. Repeat with 49 events, reversed order, a different IP, a different domain and a late event. Only the first should qualify. Repeat boundary and duplicate tests for each deployed rule.

CRE observes arrival order. The source engine uses event timestamps, distinct IDs, strict ordering and explicit window boundaries. Same-second ties, reordered delivery, restarts, repeated anchors and late data can differ. Keep the original collector running independently until parity is established. For confirm families always run the listed collector and finish command on complete, time-sorted, single-tenant exports. Never restrict replay to CRE hits. Provide a complete epoch-second watermark when requested. The four IdP absence checks need both the full lookback and the subsequent grace interval.

## Counter deployment

The six counter worksheets require the distinct-property frequency test and same-event rule dependencies. Validate both on your QRadar version before cutover. Keep every rule disabled until its properties and earlier dependencies exist. The YAML describes Rule Wizard inputs, not a supported import format.

Run the normalization command above with `--cre` or reproduce the stateless mappings under `derived_fields` in your ingestion pipeline. Create each derived property as an extracted string available at rule evaluation. A bare path copies the normalized value. A leading equals sign denotes a literal without the equals sign. A leading plus sign denotes a field whose value is prefixed with `value:`. The markers `@hour` and `@minute` extract UTC components from integer event seconds. Omit missing values. Do not group conflicting projections under a default key.

| Family | Required evidence in one window |
| --- | --- |
| AI multi-plane orchestration | Three distinct labels for identity, cloud and process activity by the same user. Deduplicate IDs before projecting one label per event. |
| IoT fleet commands and egress | At least 30 distinct command IDs and three distinct destinations for one device IP. |
| Password spray followed by success | At least ten failures and five accounts for one IP. The final event must be a success following a failure. |
| Multi-IP blocks followed by success | At least 20 blocks and two source IPs for one account. The final event must be a success following a block. |
| Creator and parent disagreement | Both kernel and process-tree roles plus two different parent identifiers for one host and child process. |
| MFA or device change and other-IP login | Both roles plus different IP addresses for the same account, in either order. |

For each mixed-role count, events outside that metric's role contribute the single reserved value `other`. For example, the IoT tests require 31 and four distinct values. A command contributes its prefixed ID and the destination placeholder. A network event contributes its prefixed destination and the command placeholder. Requiring both tests prevents one role alone from qualifying. The two disagreement rules require both distinct roles and differing values over exactly the same population. This works for unordered comparisons. The cookie rule additionally needs a specific earlier issuer, so replay remains necessary.

Create each frequency_any as a separate Global event rule. Match any listed block, then apply the distinct-property threshold to the same population and keys. Choose a test that tracks unique values, not just transitions. For no_response, enable evaluation without dispatching an event, limiting responses or opening an offense. Create all_on_event last. Select the test for matching all required rules or blocks on the current event. Add an inverted match for any excluded rule. Do not put counters in series or join their independently dispatched alerts. Test that a counter still matches on eligible events while above threshold. If it resets, only fires on the threshold crossing, or cannot participate in same-event dependencies, keep the independent reducer authoritative.

For acceptance, compare threshold-minus-one, exact threshold, duplicates, one missing role, expired evidence and cross-domain traffic. Test delayed records and a successful login outside the original window. Route ambiguous or tied events through replay. Never disable the collectors based on offline checks alone.

## Cases requiring independent confirmation

| Families | CRE signal and replay requirement |
| --- | --- |
| Four VPN or appliance logins missing IdP evidence | Use the domain-scoped last-seen reference sets. The readiness fields describe operator checks, not automatic CRE health monitoring. Wait for complete history and the grace interval. |
| AD CS, ServiceNow and web administration | Capture the request IP when the request closes a pair. When the request starts the pair, recover every initiating IP from the original records. The capture and recovery fields guide investigation. |
| Defender UI | The UI match starts the trailing sequence. Check the outer edge too. Replay ensures all three events fit one window despite separate timers. |
| Hourly transfer | Require three UTC hours and exclude two distinct UTC minutes. Replay verifies the exclusion across the full window even when counters reset. |
| Identity denials and sensitive operations | Verify both distinct operations occur after eligible denials. |
| Cookie subject conflict | Verify an earlier issue and a later use have unequal subjects. A second use alone cannot establish that relationship. |
