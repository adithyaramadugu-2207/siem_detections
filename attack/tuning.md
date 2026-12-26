# Alert triage and false positives

The [family register](tuning.csv) covers 820 families. Each row gives the grouping key, time window, base condition, previous and current priority, and an investigation note. Read the native predicates before changing a threshold. A tuning note is a hypothesis to verify, never an automatic exclusion.

## What changes at deployment

77 families have a new base severity. An additional 81 retain their label with a realigned numeric score. The 43 escalation rules overlap the severity changes. Numeric bands for this repository are low 20–39, medium 40–69, high 70–89 and critical 90–100. A second threshold can raise priority within a band. These are routing defaults, not measured confidence levels or vendor defaults.

- Google SecOps computes the score inside the outcome block. The earliest matching event can precede later escalation. Recompute during case enrichment if suppression would hide a later increase. Check that the SIEM routes by score as intended.
- Sigma levels and endpoint header severities describe the base alert. Their match logic and windows are unchanged. Use the metrics in the register for equivalent enrichment in your backend. Do not assume a Sigma converter, Falcon search or Deep Visibility filter will compute a SecOps score.
- The [optional helper](triage_score.py) accepts matched alerts as JSON lines with family and metrics fields. Provide numeric window aggregates without dollar signs, grouped by the original keys and tenant. It returns the record with triage_score. Missing or invalid evidence keeps the base score. It does not ingest raw events or apply suppression.

For example, after the TXT alert threshold of 25 queries per source in 15 minutes, the input {"family":"dns_txt_record_query_spike","metrics":{"unique_evidence":20}} returns 80. Nineteen names return 60. Use stable IDs and normalize fully qualified names before counting. For WAF probes an explicit allow result raises urgency. A blocked probe is still visible. Probe delivery does not establish execution.

## Production calibration

1. Replay known incidents, approved maintenance, missing fields and repeated records. Verify counts and detection latency in the target product. Resolve unpopulated fields before relying on priority.
2. Compare old and new routing in parallel for a full business and maintenance cycle. Separate service accounts, shared egress, high-volume servers and workstations. Review demoted matches alongside escalations.
3. Record reviewed benign and confirmed alerts, false positives per monitored entity, time to escalation and missed incidents. Track unknown outcomes separately. Reverse any adjustment that hides a confirmed case or delays a required response.
4. Scope any local exceptions to the exact actor, asset, operation and time interval. Assign an owner and expiry. Never exempt whole administrative tools, networks or cloud providers.

No production alert labels were available for this review. The thresholds prioritize evidence while preserving the original detection population. Run python attack/test_tuning.py to check score boundaries and sample fields offline.
