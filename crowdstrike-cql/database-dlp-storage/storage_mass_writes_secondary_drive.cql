// Description: Counts at least 50 file writes on drive letters E through Z per endpoint in the search interval.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Related YARA-L rule: storage_mass_writes_secondary_drive
// MITRE ATT&CK: Unmapped
// Enterprise visibility: Context

#event_simpleName=/FileWritten/ | TargetFileName=/(^|\\)[E-Z]:\\/i | groupBy([cid, aid, ComputerName], function=count()) | _count >= 50
