// Description: Flags driver file creation or kernel service commands referencing user-writable paths.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1543.003
// Technique scope: Windows Service (Partial)
// Rule name: Driver file creation or kernel service commands referencing user-writable paths
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: DriverLoad, ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, ComputerName, UserName, TargetFileName
// Related YARA-L rule: driver_file_creation_or_kernel_service_commands_referencing_user_writable_paths
// Severity: CRITICAL
// Enterprise visibility: Partial

(#event_simpleName=DriverLoad ImageFileName=/\\(Users|Temp|ProgramData|AppData)\\.*\.sys$/i)
OR
(#event_simpleName=ProcessRollup2 ImageFileName=/(^|[\\\/])sc\.exe$/i CommandLine=/(create|config).*kernel.*\\(Users|Temp|ProgramData)\\/i)
| table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine, TargetFileName])
