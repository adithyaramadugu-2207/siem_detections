// Description: Flags SQL Server launching a command shell, PowerShell or Windows Script Host.
// CVE: No specific CVE mapped
// Rule name: SQL Server launching a command shell, PowerShell or Windows Script Host
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Database, DLP and storage
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ParentBaseFileName, ImageFileName, @timestamp, cid, ComputerName, CommandLine
// Related YARA-L rule: sql_server_launching_a_command_shell_powershell_or_windows_script_host
// Severity: HIGH
// MITRE ATT&CK: T1059
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | ParentBaseFileName=/^sqlservr\.exe$/i | ImageFileName=/(cmd|powershell|wscript)\.exe$/i | table([@timestamp, cid, ComputerName, CommandLine])
