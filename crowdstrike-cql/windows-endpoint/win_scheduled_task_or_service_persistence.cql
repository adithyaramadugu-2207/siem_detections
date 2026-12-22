// Description: Flags task or service creation commands referencing user-writable paths.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1053.005, T1543.003
// Severity: HIGH
// Related YARA-L rule: win_scheduled_task_or_service_persistence

#event_simpleName=ProcessRollup2 | ImageFileName=/(schtasks|sc)\.exe$/i | CommandLine=/(\/create|create\s+).*\\(Users|Temp|ProgramData|AppData)\\/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
