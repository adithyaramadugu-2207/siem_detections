// Description: Command line requests shadow copy or backup catalog deletion or a BCDEdit recovery disable operation. Check command results and whether recovery options changed.
// CVE: No specific CVE mapped
// Rule name: Command line requests shadow copy or backup catalog deletion or a BCDEdit recovery disable operation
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
