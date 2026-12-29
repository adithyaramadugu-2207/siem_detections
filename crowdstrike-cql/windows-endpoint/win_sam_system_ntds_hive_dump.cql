// Description: Flags command lines referencing registry hive export or Active Directory database extraction.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1003.002, T1003.003
// Technique scope: Security Account Manager | NTDS (Partial)
// Rule name: Command lines referencing registry hive export or Active Directory database extraction
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, CommandLine, @timestamp, cid, ComputerName, UserName, ImageFileName
// Related YARA-L rule: command_lines_referencing_registry_hive_export_or_active_directory_database_extraction
// Severity: CRITICAL
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | CommandLine=/(reg\s+save\s+hklm\\(sam|system|security)|ntdsutil.*ifm|esentutl.*ntds\.dit)/i | table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine])
