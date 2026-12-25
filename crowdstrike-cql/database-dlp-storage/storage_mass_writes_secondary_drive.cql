// Description: Counts at least 50 file writes on drive letters E through Z per endpoint in the search interval.
// CVE: No specific CVE mapped
// Rule name: At least 50 file creations on drive letters E through Z on one host
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Database, DLP and storage
// Event streams: /FileWritten/
// Query fields: #event_simpleName, TargetFileName, cid, aid, ComputerName
// Related YARA-L rule: at_least_50_file_creations_on_drive_letters_e_through_z_on_one_host
// Severity: MEDIUM
// MITRE ATT&CK: Unmapped
// Enterprise visibility: Context
// Scope: Count at least 50 writes per host in 15 minutes. Use a 15-minute search or external aggregation.

#event_simpleName=/FileWritten/ | TargetFileName=/(^|\\)[E-Z]:\\/i | groupBy([cid, aid, ComputerName], function=count()) | _count >= 50
