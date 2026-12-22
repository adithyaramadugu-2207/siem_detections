// Description: Flags remote support tools running from user or temporary directories.
// CVE: No specific CVE mapped
// Severity: HIGH
// Related YARA-L rule: vpn_remote_support_tool_execution
// MITRE ATT&CK: T1219.002
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 | ImageFileName=/(anydesk|teamviewer|screenconnect|rustdesk|syncro)\.exe$/i | ImageFileName=/\\(Users|Temp|Downloads|AppData)\\/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
