// Description: Command line requests shadow copy or backup catalog deletion or a BCDEdit recovery disable operation. Check command results and whether recovery options changed.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1490
// Technique scope: Inhibit System Recovery (Direct)
// Rule name: Command line requests shadow copy or backup catalog deletion or a BCDEdit recovery disable operation
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, CommandLine, @timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName
// Related YARA-L rule: windows_recovery_or_backup_removal_commands
// Severity: CRITICAL
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| CommandLine=/(vssadmin.*delete.*shadows|wmic.*shadowcopy.*delete|wbadmin.*delete.*catalog|bcdedit.*recoveryenabled.*no)/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
