// Description: Flags task or service creation commands referencing user-writable paths.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1053.005, T1543.003
// Technique scope: Scheduled Task | Windows Service (Partial)
// Rule name: Task or service creation commands referencing user-writable paths
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, ComputerName, UserName
// Related YARA-L rule: task_or_service_creation_commands_referencing_user_writable_paths
// Severity: HIGH
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | ImageFileName=/(^|[\\\/])(schtasks|sc)\.exe$/i | CommandLine=/(\/create|create\s+).*\\(Users|Temp|ProgramData|AppData)\\/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
