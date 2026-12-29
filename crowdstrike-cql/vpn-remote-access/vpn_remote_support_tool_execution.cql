// Description: Flags remote support tools running from user or temporary directories.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1219.002
// Technique scope: Remote Desktop Software (Partial)
// Rule name: Remote support tools running from user or temporary directories
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | VPN and remote access
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, @timestamp, cid, ComputerName, UserName, CommandLine
// Related YARA-L rule: remote_support_tools_running_from_user_or_temporary_directories
// Severity: HIGH
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | ImageFileName=/(^|[\\\/])(anydesk|teamviewer|screenconnect|rustdesk|syncro)\.exe$/i | ImageFileName=/\\(Users|Temp|Downloads|AppData)\\/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
