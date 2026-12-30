# QRadar Custom Rules Engine setup

The [CRE inventory](../cre.csv) contains the 29 families without standalone Ariel correlations. Each YAML file is a **Rule Wizard worksheet** with exact building-block predicates and event-rule parameters. It is not an IBM Content Management Tool package or an API payload. Create the objects on the target console, then export the verified objects and dependencies using [IBM's Content Management Tool](https://www.ibm.com/support/pages/qradar-best-practices-when-using-content-management-tool-export-custom-data).

| Mode | Families | Disposition |
| --- | ---: | --- |
| sequence | 12 | Ten ordered sequences and two pairs with both arrival directions. Test receipt-time behavior before enabling alerts. |
| counter | 8 | Independent distinct-value counters evaluated on the same event. Verify your console supports sustained counter matches. |
| confirm | 9 | Use 12 CRE closing-event rules and scoped Ariel decision searches. Preserve the independent replay path. |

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

The eight counter worksheets require the distinct-property frequency test and same-event rule dependencies. Validate both on your QRadar version before cutover. Keep every rule disabled until its properties and earlier dependencies exist. The YAML describes Rule Wizard inputs, not a supported import format.

Run the normalization command above with `--cre` or reproduce the stateless mappings under `derived_fields` in your ingestion pipeline. Create each derived property as an extracted string available at rule evaluation. A bare path copies the normalized value. A leading equals sign denotes a literal without the equals sign. A leading plus sign denotes a field whose value is prefixed with `value:`. The markers `@hour` and `@minute` extract UTC components from integer event seconds. Omit missing values. Do not group conflicting projections under a default key.

| Family | Required evidence in one window |
| --- | --- |
| AI multi-plane orchestration | Three distinct labels for identity, cloud and process activity by the same user. Deduplicate IDs before projecting one label per event. |
| IoT fleet commands and egress | At least 30 distinct command IDs and three distinct destinations for one device IP. |
| Password spray followed by success | At least ten failures and five accounts for one IP. The final event must be a success following a failure. |
| Multi-IP blocks followed by success | At least 20 blocks and two source IPs for one account. The final event must be a success following a block. |
| Creator and parent disagreement | Both kernel and process-tree roles plus two different parent identifiers for one host and child process. |
| MFA or device change and other-IP login | Both roles plus different IP addresses for the same account, in either order. |
| Hourly sensitive transfer | Within 150 minutes, count three distinct UTC hours for one user, target, rule and minute. Exclude two or more distinct minutes over the broader user, target and rule key. |
| Identity denials and sensitive operations | For one user within ten minutes, require five denials and a sequence of two different allowed operations after a denial. Both tests must match the same allowed event. |

For identity denials, use the sequence variant with the same account and different product event types **after** the earlier denial. A count of two arbitrary operations anywhere in the window is insufficient. Test with one operation before all denials, repeated identical operations and repeated anchors. For hourly transfers, verify that the minute exclusion stays matched even after a third event returns to the initial minute. Use replay if either condition cannot be enforced on the installed version.

For each mixed-role count, events outside that metric's role contribute the single reserved value `other`. For example, the IoT tests require 31 and four distinct values. A command contributes its prefixed ID and the destination placeholder. A network event contributes its prefixed destination and the command placeholder. Requiring both tests prevents one role alone from qualifying. The two disagreement rules require both distinct roles and differing values over exactly the same population. This works for unordered comparisons. The cookie rule additionally needs a specific earlier issuer, so replay remains necessary.

Create each frequency_any as a separate Global event rule. Match any listed block, then apply the distinct-property threshold to the same population and keys. Choose a test that tracks unique values, not just transitions. For no_response, enable evaluation without dispatching an event, limiting responses or opening an offense. Create all_on_event last. Select the test for matching all required rules or blocks on the current event. Add an inverted match for any excluded rule. Do not put counters in series or join their independently dispatched alerts. Test that a counter still matches on eligible events while above threshold. If it resets, only fires on the threshold crossing, or cannot participate in same-event dependencies, keep the independent reducer authoritative.

For acceptance, compare threshold-minus-one, exact threshold, duplicates, one missing role, expired evidence and cross-domain traffic. Test delayed records and a successful login outside the original window. Route ambiguous or tied events through replay. Never disable the collectors based on offline checks alone.

## Cases requiring independent confirmation

The nine remaining families keep their original collector and finish command. New reference data and evidence searches are supplementary. Do not create offenses from preliminary matches alone.

| Families | CRE configuration | Independent check |
| --- | --- | --- |
| Four missing-IdP logins | Maintain the per-user set and a second domain-scoped feed marker refreshed only by the IdP block. Treat check_feed as a telemetry warning. | A quiet domain can also have no active users. A populated marker cannot prove completeness. Require the full history and grace period, then check for matching successful IdP events. |
| AD CS, ServiceNow and web administration | Add each request IP to a domain-specific map of sets keyed by host, with last-seen expiry. Preserve both sequence directions. | A live set can contain stale IPs. Recover the exact request sources from the original window. |
| Defender UI | The UI match starts the trailing sequence. The outer edge must match on that same final reading. | Check the earliest inactive reading predates the latest protected UI reading, both within 15 minutes and strictly before the final inactive reading. |
| Cookie subject conflict | Record the issue subject in a domain-specific reference map keyed by application and session. Apply the added AQL filter on use. Route check_issuer to investigation. | A single-value map can overwrite an earlier issuer. Search all earlier issues with a subject different from the accepted use. |

In the Rule Wizard, create the [reference collections and responses](https://www.ibm.com/docs/en/qradar-on-cloud?topic=cr-configuring-rule-response-add-data-reference-data-collection) named in each worksheet. Use string keys and values with exact case, TTL from last sighting and isolated domains. For the cookie worksheet, @session is a compact JSON array of application and session ID, in that order. Do not truncate keys. Treat session identifiers as sensitive. Match the named use block **and** the event rule's aql_filter. The domain-aware REFERENCEMAP lookup requires a console supporting this function in CRE filters. Keep the original sequence and replay if any optional enrichment is unavailable. The readiness and capture fields describe operator checks.

### CRE and Ariel decision workflow

The nine families use 12 closing-event paths. AD CS, ServiceNow and web administration have two paths each because either role can arrive last. The four IdP checks, cookie conflict and Defender UI each have one. All 12 are **hybrid** paths. CRE identifies eligible events and Ariel evaluates their history. The console does not run these Python commands automatically.

1. Read ariel_by_terminal_role in the worksheet. For each role, use the discovery command to print an Ariel search. Run it in Log Activity with a UTC console and export each original d_source and d_body pair. This independent scan includes eligible records even when no sequence fired. Check pagination and truncation. Deduplicate retries by trusted domain, family, role and stable ID.
2. Optional live intake uses the new terminal event rules. They match the named building block without waiting for other rules. Configure [Send to Forwarding Destinations](https://www.ibm.com/docs/en/qsip/7.5.0?topic=systems-using-custom-rules-rule-responses-forward-data) only for an approved internal destination that preserves the original envelope and trusted domain. Otherwise leave forwarding disabled and use local discovery. Never forward alerts back into the source feed.
3. Run the query command for each terminal record and execute the resulting AQL. Use the original domain from a trusted source and an independently verified completeness watermark. Scan start is inclusive. IdP searches stop one full grace interval before the watermark. Retry with overlap after delayed ingestion. Do not use the local clock as proof of completeness.
4. A decision row requires the original terminal ID, timestamp, role and grouping values in the same domain. Missing IdP queries require a matching login and zero corresponding IdP successes. A missing login cannot produce a positive. Request-ending queries require a prior change, including the same second. Change-ending queries return each initiating IP, using a [one-column subquery](https://www.ibm.com/docs/en/qradar-on-cloud?topic=language-aql-subquery) for the terminal domain. Cookie checks exclude same-second issues. Defender requires earliest inactive < latest UI < final reading inside one window.
5. Use [HAVING](https://www.ibm.com/docs/en/qradar-on-cloud?topic=structure-having-clause) queries in interactive Ariel searches, not scheduled time-series reports. Run the original reducer independently until the target console has demonstrated parity. Use replay if input completeness, domain isolation, query execution or result integrity is uncertain. Keep the terminal alongside each decision for attribution. Empty or failed searches must never establish absence.

Example for a login at epoch 1700000000 in domain 7 with a verified 15-minute grace period. The first command discovers eligible logins. Save one original envelope as login.json before the second command.

```sh
python translations/cre.py vpn_login_without_correlated_idp_mfa vpn --since 1699999400 --domain 7 --watermark 1700000900
python translations/cre.py vpn_login_without_correlated_idp_mfa vpn --decision --domain 7 --watermark 1700000900 < login.json
```

The regression suite executes translated query logic against offline SQLite fixtures. It checks boundaries, wrong domains, missing terminals, multiple request IPs and positive and negative records. It does not compile AQL on a QRadar console.

### Render a scoped Ariel search

Use the original normalized terminal record with d_source and d_body, not a CRE notification. Select the role from ariel_by_terminal_role. Supply the trusted QRadar domain and the latest complete ingestion time in integer epoch seconds. This example uses the VPN login role in domain 7.

```sh
python translations/cre.py vpn_login_without_correlated_idp_mfa vpn --domain 7 --watermark 1700000900 < login.json
```

The command prints a read-only AQL query for Log Activity. Use a UTC console, whole-second event times mapped to starttime and a deduplicated single-tenant feed. Check that START and STOP cover the requested interval. Do not paste the full query into a CRE filter. If the generator rejects a key, the domain is unknown, results are truncated or data is late, use independent replay. For absence searches, a caller-supplied watermark must cover the login plus the full grace period. The generator cannot measure ingestion health.

- missing_idp requires a successful complete query with evidence_count equal to zero.
- prior_change requires a positive count. Attribute it to the terminal request IP.
- request_sources returns one row per matching initiating IP. Retain every row.
- other_issuer requires a positive count for a different earlier issuer.
- prior_pair requires non-null earliest_inactive strictly less than latest_ui. The search excludes the terminal second.

Run the original collectors independently, including events that did not trigger CRE. An evidence search explains one candidate and cannot recover a candidate that never fired.
