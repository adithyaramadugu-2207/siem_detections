// Description: Flags Veeam or IIS child commands and commands targeting backup or recovery services.
// CVE: No specific CVE mapped
// Rule name: Veeam or IIS child commands and commands targeting backup or recovery services
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ParentBaseFileName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName
// Related YARA-L rule: veeam_or_iis_child_commands_and_commands_targeting_backup_or_recovery_services
// Severity: CRITICAL
// MITRE ATT&CK: T1490
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | ((ParentBaseFileName=/^(w3wp|Veeam.*)\.exe$/i AND ImageFileName=/(cmd|powershell|pwsh|vssadmin|wbadmin)\.exe$/i)
  OR CommandLine=/(vssadmin.*delete\s+shadows|wbadmin\s+delete\s+catalog)/i) | table([@timestamp, cid, aid, ComputerName, ImageFileName, CommandLine])
