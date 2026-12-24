// Description: Flags commands that delete recovery data or disable Windows recovery.
// CVE: No specific CVE mapped
// Rule name: Commands that delete recovery data or disable Windows recovery
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, CommandLine, @timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName
// Related YARA-L rule: commands_that_delete_recovery_data_or_disable_windows_recovery
// Severity: CRITICAL
// MITRE ATT&CK: T1490
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| CommandLine=/(vssadmin.*delete.*shadows|wmic.*shadowcopy.*delete|wbadmin.*delete.*catalog|bcdedit.*recoveryenabled.*no)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
