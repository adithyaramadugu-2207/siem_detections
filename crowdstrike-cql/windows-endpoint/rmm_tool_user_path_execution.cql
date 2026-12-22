// Description: Flags remote administration tools launched from user-writable paths.
// CVE: No specific CVE mapped
// Severity: HIGH
// Related YARA-L rule: rmm_tool_user_path_execution
// MITRE ATT&CK: T1219.002
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(anydesk|screenconnect|gotoassist|rustdesk|syncro|client32).*\.exe$/i
| ImageFileName=/\\(Users|Downloads|Temp|AppData|ProgramData)\\/i
| table([@timestamp, cid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine])
