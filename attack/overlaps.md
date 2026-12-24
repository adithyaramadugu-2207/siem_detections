# Alert overlap and migration

The review compared 794 families across all 19 categories. After four merges the active inventory contains 790 families, including 330 endpoint pairs. The original 64 Kill Chain Sigma files are alternate deployments of existing families. Deploy one translation per family and backend.

## Replacing retired alerts

Use the [ID mapping](consolidated.csv) to redirect dashboards, exceptions and case routing. Deploy the survivor and validate it before disabling its predecessor. Do not enable both on the same feed. The retained alert has the same grouping and time window as its narrower counterpart.

| Active family | Base alert | Additional YARA-L outcome |
|---|---|---|
| [NXDOMAIN](../google-secops-yaral/dns/dns_nxdomain_burst_dga_indicator.yaral) | 25 responses per source in 15 minutes | diverse_failures flags 40 named responses across 30 names. Missing names still count toward the base. |
| [Long DNS names](../google-secops-yaral/dns/dns_tunneling_long_subdomain_burst.yaral) | 25 queries longer than 65 characters per source in 15 minutes | diverse_queries flags 60 queries across 30 names. |
| [Multi-country login](../google-secops-yaral/identity-saas/idp_multi_country_login.yaral) | Successful logins in two countries for one user in 30 minutes | multi_ip flags three IPs with at least two countries among IP-bearing records. |
| [HTTP POST](../google-secops-yaral/web-proxy/proxy_high_volume_http_post_exfil.yaral) | 100 MiB or more per source and host in 15 minutes | repeated_upload flags 100 positive-byte requests exceeding 100 MiB in total. |

Each additional condition implies the base trigger for normalized records. Count one DNS question per event and use nonnegative byte counters. The retained suppression window applies to the whole alert. A later escalation during suppression may not generate a second notification. Refresh case enrichment from the source window if escalation timing matters. Sigma correlations implement the base triggers. Calculate the additional outcomes in the destination backend if needed.

## Similar behavior kept separate

- Cloud VM creation uses 15- and 30-minute windows. The longer window catches slower activity and the shorter one provides faster notification. Keep the window in case context.
- Secret reads use either 20 operations or 15 operations across ten names. Missing resource identifiers and smaller diverse bursts make both paths useful.
- Authentication failures distinguish high volume over ten minutes, account spread over fifteen minutes and a subsequent successful login. A related success changes the investigation.
- Provider anonymizer verdicts differ from maintained IP lists. Large uploads differ from repeated small uploads. Inbound database and remote administration connections use distinct port sets.
- For overlapping alerts on the same activity, group cases by tenant, behavior, subject and destination or session over the longest relevant window. Preserve rule IDs, earliest and latest evidence, and maximum severity. Avoid suppressing a new success after failures.

## Sigma prerequisites

Ten groups shared generic Sigma selectors across distinct behaviors. The corrected files use flattened UDM fields, distinguishing allow versus block, email hash versus sender, distinct parent images, port sets, trust inventories, source types and thresholds. Each ref.NAME field is the boolean result of checking the corresponding YARA-L list %NAME against the field in its event clause. Populate explicit false only after a successful negative lookup. Missing lists must not be treated as approval or denial.

Load multi-document files together. Emit only the final correlation and verify backend support for event_count, value_count, value_sum and temporal_ordered as applicable. Process the original event timestamp and isolate tenants. Single-event input documents are not separate alerts.

Four rules require multiple metrics in one window. Run the [window adapter](overlap_windows.py) or implement its grouping in your backend. Feed one tenant per process, one flattened UDM JSON object per line, sorted by integer event_time in Unix seconds. Use opaque non-secret session identifiers and stable metadata.id values. Deduplicate flow records upstream. The adapter emits trailing windows after each event. Ingest these as product siem, service overlap_windows and suppress repeated matches by stream and group.

| Stream | Key and window | Required measurements |
|---|---|---|
| delegated_api | Actor, audience and token ID, 5 minutes | Distinct requests, devices and addresses on accepted delegated requests |
| cookie_http | Provider, actor, host and session, 5 minutes | Distinct requests, devices and addresses on allowed cookie sessions |
| bidirectional | Source and destination IP, 1 hour | Sent and received totals where both counters are present |
| outbound | Source and destination IP, 1 hour | Total and mean positive bytes sent, even if the receive counter is absent |

Run python attack/test_overlaps.py with PyYAML to check active selector fingerprints, the migration table, thresholds and window isolation. Equivalent behavior expressed in different languages or log schemas still needs local replay.
