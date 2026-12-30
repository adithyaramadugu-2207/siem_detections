# Deploy the five query translations

The [family index](index.csv) lists all 835 families, input sources, paths, correlation requirements and Defender limitations. The [property map](fields.csv) links flattened source keys to projected properties. The canonical input is the standalone Sigma file in the same category. A source change requires regeneration and review. Existing filenames stay stable. Elastic files under `elastic-eql` use **ES|QL**, including files with the historical `.eql` suffix. Paste them into the ES|QL editor.

## Native correlation

Use [native.csv](native.csv) to choose a query by family and target. Paths are relative to the repository root. Each entry has a fallback collector. No existing collector or reducer was replaced. The 723 additional searches implement existing detections and do not increase ATT&CK coverage counts.

| Target | Rolling | Requires a complete cutoff | Snapshot | CRE with replay fallback |
| --- | ---: | ---: | ---: | ---: |
| [Splunk SPL](native/splunk-spl/) | 183 | 5 | 0 | 0 |
| [Sentinel KQL](native/sentinel-kql/) | 183 | 5 | 0 | 0 |
| [Elastic ES\|QL](native/elastic-eql/) | 183 | 5 | 0 | 0 |
| [QRadar AQL](native/qradar-aql/) | 0 | 0 | 159 | 29 |

### QRadar CRE

Use the [29 Rule Wizard worksheets](qradar-cre/README.md) for the [families without AQL snapshots](cre.csv). The native.csv mode describes the query engine only. Its CRE recipe column links to the corresponding configuration. Twelve families use sequences, eight use [native counters](qradar-cre/README.md#counter-deployment) and nine use [CRE with Ariel discovery and decision searches](qradar-cre/README.md#cre-and-ariel-decision-workflow). The confirm label identifies these hybrid paths. Replay remains available for all 29. Enable the optional --cre projections and verify same-event rule dependencies before using the counter designs. These are manual configuration instructions, not import packages. Keep replay for event-time fidelity.

### Deployment

1. Regenerate the normalized feed with `python translations/events.py normalize`. Refresh [field mappings](fields.csv) for grouping keys, metric inputs and stable `metadata.id`. Use one tenant, one immutable record per event ID, integer epoch seconds and consistent case. Omit missing fields and empty keys. Map event time to `_time`, `TimeGenerated`, `@timestamp` or `starttime` exactly. Keep the original dotted keys in Sentinel EventJson.
2. Select the file under `translations/native/` from the matrix. For example, compare the [Sentinel lockout search](native/sentinel-kql/identity-saas/idp_brute_force_single_account_lockout.kql) to its [input filter](../sentinel-kql/identity-saas/idp_brute_force_single_account_lockout.kql). A native result already applies correlation. Do not feed its grouped output into events.py. For a shared input filter, schedule each native family separately because the thresholds differ.
3. For rolling searches, bound the search by event time. Include at least the full window before the reporting interval, plus ingestion delay. Alert on newly completed endpoints only. Keys key0, key1 and subsequent keys follow the header order. Metrics m0, m1 and subsequent metrics follow the listed tests. Reference the Sigma aliases for role-specific fields. Deduplicate by family, tenant, group and window_end (epoch seconds), including partition values. Preserve the original notification suppression.
4. For four missing-IdP searches, retrieve at least two windows before the reporting interval. The first window looks back from the login and the second allows time to confirm absence. The fifth cutoff search checks one to four events for an observed vendor. No events at all require heartbeat monitoring. Use a finite Splunk latest time (exclusive). Sentinel and Elastic use the current second. For delayed or historical batches, set cutoff to the last complete second and restrict inputs accordingly, or use the reducer with `--watermark`.
5. Run QRadar snapshots as bounded Ariel searches with coalescing disabled. Each evaluates one window ending now. LAST includes a retrieval margin and the starttime predicate enforces the actual boundary. They cannot replay every rolling endpoint between runs. Keep the original collector and reducer for continuous coverage, late events and the 29 rows with CRE worksheets. The matrix explains each unsupported condition. IBM documents [HAVING restrictions](https://www.ibm.com/docs/en/qradar-on-cloud?topic=structure-having-clause) for scheduled reports and time series. Do not promote an aggregate search directly to a CRE offense without testing.
6. Compare results to a replay of the fallback collector for known alerts, negatives, repeated IDs, same-second ties, cross-window traffic and incomplete sources before enabling notifications. Route only one result stream to paging. Native searches evaluate events tied at one second together. Use ordered replay when intermediate counts within that second matter.

### Capacity and testing

SPL and ES|QL expand adjacent time slots and filter by exact differences to retain cross-boundary events. Sentinel uses keyed joins. Temporal combinations and exact sets can consume substantial memory for busy groups. Check [Splunk expansion limits](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/9.4/search-commands/mvexpand), Kusto join limits, ES|QL result caps and [VALUES memory usage](https://www.elastic.co/docs/reference/query-languages/esql/functions-operators/aggregation-functions/values). Use recent versions supporting the functions in each query, including ES|QL MV_APPEND, MV_EXPAND, DISSECT and base64 conversion. Partition by complete group keys and shorten reporting intervals with overlap. If truncation, unavailable functions, missing telemetry, coalescing or resource limits prevent faithful execution, retain the original collector and replay path.

`python translations/build.py --write` regenerates both sets. `python translations/verify.py` checks inventory, output parity, predicates, thresholds, time boundaries and reference replay. `pwsh -File translations/test_kql.ps1` also analyzes all native Sentinel queries against fixture schemas. Live product execution and capacity tests remain deployment checks.

## Reading correlation comments

The description states the intended signal. **Correlation required** means the filter returns inputs for the reducer. Use the corresponding Sigma input names without the family prefix to identify roles. All listed tests must hold. Standard windows exclude the start and include the end. Compound windows include both endpoints. Absence checks look back from the login and wait for complete ingestion. A low-count check requires at least one observed event. Rebuild the comments with the queries whenever a threshold, key or window changes.

## Before enabling alerts

Use an isolated tenant, a bounded batch and one source mapping at a time. The four SIEM targets use a **normalized feed**. Existing vendor indexes or default tables need an ingestion mapping. Defender uses native Advanced Hunting tables. All queries are for hunting until tested with tenant data. Never treat a matched role as a completed sequence.

1. Find the family in index.csv. Read the original YARA-L prerequisites and the Sigma logsource and field names. Map the exact case-sensitive fields to native telemetry. The input source key joins product, category and service with dots, omitting missing components. For example, `udm.normalized` and `windows.process_creation` are different sources. Do not mix tenants or synthesize missing logs.
2. Supply one JSON object per line with `d_source` and `d_body`. The latter is a flattened object with a stable, source-unique `metadata.id` and integer epoch seconds in `metadata.event_timestamp.seconds`. Preserve strings, numbers and booleans. Omit missing values. Expand arrays upstream while preserving event identity and related fields together. For each `ref.NAME` field, supply a boolean from the corresponding approved list lookup. Omit unavailable results. Unknown lookup results do not satisfy exclusion predicates. For precomputed services such as `ordered_tcp`, `boundary_pairs`, `proxy_channels`, `proxy_windows` and `overlap_windows`, run the existing [specialized reducers](../attack/platform-audit.md) or equivalent preprocessing before normalization.
3. Run `python translations/events.py normalize < source.jsonl > feed.jsonl`. The adapter retains the body as JSON text, projects the indexed properties and checks input source names. It does not guess parser mappings. Avoid logging sensitive payloads. Restrict access, retention and export destinations. Use the original event time for the platform timestamp.
4. Configure the destination below, run the query over a complete lookback, then export **all** results as JSON lines with `d_source` and `d_body` in ascending event time. Field names must match exactly. Check for pagination, truncated properties and result limits. Do not run absent-event rules across ingestion gaps.
5. When using the original collector files, for `single` rows the filter evaluates the Sigma selection. For every other mode, the file selects **candidates only**. Run `python translations/events.py finish FAMILY < results.jsonl` or implement the same logic in the backend. It re-evaluates each role, deduplicates the event ID per role and outputs matching JSON lines. A single export from the canonical Collector feeds both rules of a shared pair. Schedule each collector once. Configure downstream suppression and routing from the original rule and [tuning registry](../attack/tuning.csv).

| Destination | Ingestion or deployment contract |
|---|---|
| Splunk SPL | Set index to `detections` and sourcetype to `dac:normalized`. Extract JSON fields once, including the full string `d_body`. The query scopes the search and returns the candidate envelope. |
| Microsoft Sentinel KQL | Create a custom `DetectionEvents_CL` table. Map event time to `TimeGenerated` (datetime), `d_source` to `SourceKey` (string), and `d_body` to `EventJson` (string). Query-time parsing retains dotted field names. |
| Elastic ES|QL | Map `dac-normalized-*` with `@timestamp`, `d_source` and all referenced projected columns as keyword strings except the timestamp, which is a date. Keep `d_body` retrievable as a string. Predeclare missing columns before searching. The queries use GROK named captures for regex semantics. Check extraction warnings, string limits and the ES|QL result cap. |
| QRadar AQL | Define DSM custom event properties named `d_source`, `d_body` and the required projected properties. Use the QRadar types in fields.csv. Set the search period explicitly in the console. Schedule any required reducer before firing a CRE offense. |
| Defender XDR | Run KQL in Advanced Hunting on the appropriate OS and onboarded devices. Use Timestamp, DeviceId and ReportId for event identity. Verify ActionType support on each sensor. File and registry operations, network connections and process launches use separate tables. DeviceEvents API calls depend on sensor support. |

The eight Defender families marked in the final index column are endpoint evidence only. They cannot independently establish cross-plane identity changes, file reads, Sysmon thread events, audit events or process access. Retain their SIEM counterparts. For host burst searches, allow full lookback and narrow the device population before the rolling self-join. The standalone query files do not create scheduled rules or enable automated actions.

## Window behavior and shared filters

There are 647 single selectors, 132 standard correlations and 56 [compound plans](../attack/window-plans.json). The standard reducer uses rolling (start, end] windows, exact distinct counts, sums, alias-aware grouping, and distinct records for temporal roles. Ordered roles require increasing seconds. A low-count window needs `--watermark END_EPOCH` and at least one observed event. Negative VPN plans also need completed ingestion and a watermark to flush pending absences. Empty feeds require a separate heartbeat. Keep one full lookback of preceding events across batches. The reference implementation keeps batch state in memory. Replay tests should include missing fields, exact boundaries, repeated IDs, out-of-order arrivals and different tenants. The reducer can emit multiple qualifying windows. Use the original suppression interval and group keys when deduplicating notifications.

| Shared collector | Additional result | Difference |
|---|---|---|
| `blocked_logins_15_events_ten_accounts` | `blocked_logins_50_events_25_accounts` | Two thresholds for total failures and distinct users |
| `cloud_ec2_vm_compute_instance_mass_launch` | `cloud_vm_creation_or_update_burst` | Ten matching events over 15 versus 30 minutes |

The four SIEM directories each retain 835 entry points and 833 distinct executable filters. Both members of each pair remain individually selectable. No family is dropped to remove duplication.

## Replay example

This Python snippet creates ten synthetic blocked sign-ins spanning a fixed clock boundary. It does not send telemetry anywhere.

```python
import json

with open("source.jsonl", "w", encoding="utf8") as output:
    for i in range(10):
        event = {"metadata.id": str(i), "metadata.event_timestamp.seconds": 895 + i,
                 "metadata.event_type": "USER_LOGIN", "security_result.action": "BLOCK",
                 "target.user.userid": "test-user", "principal.ip": "192.0.2.5"}
        print(json.dumps({"d_source": "udm.normalized", "d_body": event}), file=output)
```

Run from the repository root in Bash. The finish command accepts normalized rows directly for an offline replay. Expect one result with metric 10. Change the last account for a negative control.

```bash
python translations/events.py normalize < source.jsonl > feed.jsonl
python translations/events.py finish idp_brute_force_single_account_lockout < feed.jsonl
```

## Maintenance and verification

The full suite discovers both historical review runners. Run all 18 P1 reviews with `python attack/test_p1_reviews.py` and all 27 P2 reviews with `python attack/test_p2_reviews.py`. To isolate a review, append its original gap count, for example `--review 29`.

Use Python 3.11+ in a virtual environment. Install the pinned dependencies from [requirements.txt](requirements.txt). `python translations/build.py --write` rebuilds the five trees and indexes from Sigma. Inspect the diff and rerun `python translations/verify.py`. Run `pwsh -File translations/test_kql.ps1` for additional Kusto compiler checks using the pinned Microsoft package. Both run in CI without cloud credentials. The Kusto check uses table fixtures, not tenant data. Other target checks cover generated text, source consistency and offline fixtures. Test in each vendor console before deployment. Google SecOps Terraform does not deploy these translations.

## Audited inputs

Update ingestion before replacing the appliance collectors. Use events.py normalize or implement these derived fields in both the flattened Sigma input and the translated feed, including d_body.

- device_join.ip uses target.ip on USER_LOGIN and NETWORK_HTTP and principal.ip on local appliance events. Match against the outbound source before NAT.
- device_join.hostname uses principal.hostname on NETWORK_CONNECTION and target.hostname on administrative events. Keep naming consistent across products. Leave missing identities empty. Never substitute the client or peer.
- Map IPADOS to IOS in principal.platform before ingest. The [UDM field reference](https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list) is the source for [the reviewed subset](udm_subset.json). Review additions against that reference. The subset covers paths and used enum literals, including explicit handling of timestamp seconds, structured additional fields and the registry key path.

[Regression tests](test_audit.py) check field paths, enum literals, [suppression intervals](https://docs.cloud.google.com/chronicle/docs/yara-l/options-syntax), appliance attribution and executable boundaries. Run test_kql.ps1 separately for Kusto analysis against fixture schemas. Offline checks cannot establish parser availability, tenant false-positive rates or live rule compilation.

Ivanti, Barracuda and Expressway activity paired with outbound flows is medium-confidence context. Verify maintenance windows, destination reputation and audit results before escalation. Replay known benign traffic and confirmed incidents in shadow mode before enabling alerts. SentinelOne command substrings approximate regular expressions and can miss unusual whitespace or quoting. For log clearing, retain Windows audit events alongside process telemetry.

## Replay and deployment limits

- The adapter accepts integer strings for numeric fields in [fields.csv](fields.csv). Invalid numeric input stops the batch. Correct the record and replay the batch. Reference lookups accept booleans or the strings true and false. Missing or unrecognized lookup values cannot authorize a match. Use the adapter before sending events to the native backends.
- Defender burst queries deduplicate by timestamp, device ID, device name and report ID before joining. The AI burst also partitions by account SID with a name fallback. Inspect agent retries and scheduled automation before escalating.
- For BLF and Defender file alerts, verify the writer and the account of the launched process. A SYSTEM parent alone cannot override a known non-SYSTEM child. If the child identity is unavailable, treat the parent fallback as a lead requiring confirmation. Check updater activity and software deployment windows.
- Falcon sliding windows require ascending event time. Keep matching input below tenant sort and grouping limits, partition by customer and endpoint if necessary, overlap batches by one full window and deduplicate repeated alerts. Check search warnings before accepting a negative result. See [LogScale sliding windows](https://library.humio.com/examples/examples-slidingtimewindow-groupby-detect-event-a.html) and [sort limits](https://library.humio.com/crowdstrike-query-language/functions-sort.html).
- BLF Falcon and SentinelOne hunts return evidence for both roles. Confirm distinct events for the same endpoint within five minutes. Individual process hits can be routine. Scope broad hunts to endpoints with file evidence before triage.
