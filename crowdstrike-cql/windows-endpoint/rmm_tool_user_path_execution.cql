// Description: Flags remote administration tools launched from user-writable paths.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1219.002
// Technique scope: Remote Desktop Software (Partial)
// Rule name: Remote administration tools launched from user-writable paths
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, @timestamp, cid, ComputerName, UserName, ParentBaseFileName, CommandLine
// Related YARA-L rule: remote_administration_tools_launched_from_user_writable_paths
// Severity: HIGH
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])(anydesk|screenconnect|gotoassist|rustdesk|syncro|client32).*\.exe$/i
| ImageFileName=/\\(Users|Downloads|Temp|AppData|ProgramData)\\/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
