# Platform audit and deployment

The audit covers 820 Google SecOps and standalone Sigma families, 341 Falcon and SentinelOne pairs and 64 alternate Kill Chain Sigma files. Deployment depends on your telemetry. Preserve tenant boundaries and replay in test indexes before enabling actions.

## Sigma migration

519 legacy keyword translations now use normalized field conditions. The 364 single-event selections and 101 native correlations use product udm and service normalized. Keep case, regex, CIDR, numeric, field comparison and negation modifiers intact. For correlations, load linked documents together and alert only on the final rule. Retain the original alert UUID for routing.

Map flattened UDM fields with their original types. Expand repeated fields consistently and deduplicate by event ID. Supply ref.NAME as a boolean evaluated from the matching %NAME list and field in the YARA-L rule. Only emit false on a successful negative lookup. For lateral network scans populate both internal_source_networks and internal_target_networks with owned CIDRs. For industrial protocols outside the UDM enum, preserve the protocol in metadata.description.

## Compound windows

56 translations require [window plans](window-plans.json) and the [reference reducer](correlation_windows.py) or equivalent backend logic. Do not trigger alerts directly from their informational input roles. Run each input selection on normalized records and emit one JSON line per matched role with input set to its Sigma name and event set to the original flattened record. Include integer metadata.event_timestamp.seconds, metadata.id and every grouping and metric field. Submit one tenant per invocation in ascending time order, retaining at least one full lookback of history across batches.

Run python attack/correlation_windows.py with input on stdin. Send its JSON lines to product udm and service correlated_windows and apply the final Sigma selection. Only that selection enforces the metric thresholds. Use family and group to deduplicate results over the YARA-L suppression interval. This is a reference batch implementation. Bound batch sizes and validate throughput before streaming use.

The four negative VPN joins check preceding successful IdP logins for the same normalized account. They require complete IdP ingestion. For finite batches pass --watermark with the last fully collected Unix second to flush pending results. Never advance beyond a collection gap. A missing login is an investigation lead, not proof of MFA bypass.

See [earlier specialized mappings](overlaps.md) for the separate overlap_windows service. Use only one Sigma variant for Kill Chain families.

## Endpoint scope

Falcon joins need both process events in the search interval. Deep Visibility event filters do not enforce host-level count thresholds. Apply the per-query Scope instructions before promoting results. Cross-plane, file-read, process-access and multi-event evidence still needs the indicated SIEM inputs. Validating syntax locally cannot establish sensor field availability, native compilation or performance.
