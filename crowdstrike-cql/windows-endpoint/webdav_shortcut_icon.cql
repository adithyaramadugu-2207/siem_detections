// Description: PowerShell references saving a shortcut with a WebDAV icon path.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1187
// Technique scope: Forced Authentication (Partial)
// Rule name: PowerShell references saving a shortcut with a WebDAV icon path
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_saving_a_shortcut_with_a_webdav_icon_path
// Severity: HIGH
// Rationale: Icon resolution may trigger authentication to a remote system.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude managed shortcuts and verify destination ownership and outbound authentication.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/CreateShortcut/i
| CommandLine=/\.lnk/i
| CommandLine=/IconLocation/i
| CommandLine=/@SSL/i
| CommandLine=/DavWWWRoot/i
| CommandLine=/\.Save\(/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
