// Description: Flags command lines referencing registry hive export or Active Directory database extraction.
// CVE: No specific CVE mapped
// Severity: CRITICAL
// Related YARA-L rule: win_sam_system_ntds_hive_dump
// MITRE ATT&CK: T1003.002, T1003.003
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | CommandLine=/(reg\s+save\s+hklm\\(sam|system|security)|ntdsutil.*ifm|esentutl.*ntds\.dit)/i | table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine])
