// Description: Counts at least 10 file writes with ransomware-associated extensions per endpoint in the search interval.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1486
// Technique scope: Data Encrypted for Impact (Partial)
// Rule name: At least 10 file changes or moves with extensions associated with ransomware
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Database, DLP and storage
// Event streams: /FileWritten/
// Query fields: #event_simpleName, TargetFileName, cid, aid, ComputerName
// Related YARA-L rule: at_least_10_file_changes_or_moves_with_extensions_associated_with_ransomware
// Severity: HIGH
// Enterprise visibility: Partial
// Scope: Count at least 10 matching changes per host in 15 minutes. Writes are a proxy for renames.
// Triage: Encryption software may rewrite one file repeatedly. Check signer, path diversity and recovery activity.
// Escalation: unique_evidence >= 10 in the same window. See attack/tuning.csv for field definitions.
// Correlation required: at least 10 matching events on one endpoint within 15m.
// Use bounded searches below the sort limit and overlap batches by the full window.

#event_simpleName=/FileWritten/ | TargetFileName=/\.(locked|encrypted|enc|ransom|crypt)$/i
| sort(@timestamp, order=asc, limit=max)
| groupBy([cid, aid], function=slidingTimeWindow([count(as=hits), max(@timestamp, as=window_end)], span=15m), limit=max)
| hits >= 10
| table([window_end, cid, aid, hits])
