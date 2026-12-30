// Description: Counts at least 50 file writes on drive letters E through Z per endpoint in the search interval.
// CVE: No specific CVE mapped
// MITRE ATT&CK: Unmapped
// Technique scope: Context only (no Enterprise technique assigned)
// Rule name: At least 50 file creations on drive letters E through Z on one host
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Database, DLP and storage
// Event streams: /FileWritten/
// Query fields: #event_simpleName, TargetFileName, cid, aid, ComputerName
// Related YARA-L rule: at_least_50_file_creations_on_drive_letters_e_through_z_on_one_host
// Severity: MEDIUM
// Enterprise visibility: Context
// Scope: Count at least 50 writes per host in 15 minutes. Use a 15-minute search or external aggregation.
// Triage: Mounted network shares and backup volumes can use secondary drive letters. Confirm actual removable media and file spread.
// Escalation: unique_evidence >= 40 in the same window. See attack/tuning.csv for field definitions.
// Correlation required: at least 50 matching events on one endpoint within 15m.
// Use bounded searches below the sort limit and overlap batches by the full window.

#event_simpleName=/FileWritten/ | TargetFileName=/(^|\\)[E-Z]:\\/i
| sort(@timestamp, order=asc, limit=max)
| groupBy([cid, aid], function=slidingTimeWindow([count(as=hits), max(@timestamp, as=window_end)], span=15m), limit=max)
| hits >= 50
| table([window_end, cid, aid, hits])
