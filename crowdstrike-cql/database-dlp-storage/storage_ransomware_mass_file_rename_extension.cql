// Description: Counts at least 10 file writes with ransomware-associated extensions per endpoint in the search interval.
// CVE: No specific CVE mapped
// Rule name: At least 10 file changes or moves with extensions associated with ransomware
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Database, DLP and storage
// Event streams: /FileWritten/
// Query fields: #event_simpleName, TargetFileName, cid, aid, ComputerName
// Related YARA-L rule: at_least_10_file_changes_or_moves_with_extensions_associated_with_ransomware
// Severity: CRITICAL
// MITRE ATT&CK: T1486
// Enterprise visibility: Partial
// Scope: Count at least 10 matching changes per host in 15 minutes. Writes are a proxy for renames.

#event_simpleName=/FileWritten/ | TargetFileName=/\.(locked|encrypted|enc|ransom|crypt)$/i | groupBy([cid, aid, ComputerName], function=count()) | _count >= 10
