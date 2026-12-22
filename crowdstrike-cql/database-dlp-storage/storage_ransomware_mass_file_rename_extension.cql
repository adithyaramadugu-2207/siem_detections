// Description: Counts at least 10 file writes with ransomware-associated extensions per endpoint in the search interval.
// CVE: No specific CVE mapped
// Severity: CRITICAL
// Related YARA-L rule: storage_ransomware_mass_file_rename_extension
// MITRE ATT&CK: T1486
// Enterprise visibility: Partial

#event_simpleName=/FileWritten/ | TargetFileName=/\.(locked|encrypted|enc|ransom|crypt)$/i | groupBy([cid, aid, ComputerName], function=count()) | _count >= 10
