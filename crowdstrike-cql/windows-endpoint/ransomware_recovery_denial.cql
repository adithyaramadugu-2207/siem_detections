// Description: Flags commands that delete recovery data or disable Windows recovery.
// CVE: No specific CVE mapped
// Severity: CRITICAL
// Related YARA-L rule: ransomware_recovery_denial
// MITRE ATT&CK: T1490
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| CommandLine=/(vssadmin.*delete.*shadows|wmic.*shadowcopy.*delete|wbadmin.*delete.*catalog|bcdedit.*recoveryenabled.*no)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
