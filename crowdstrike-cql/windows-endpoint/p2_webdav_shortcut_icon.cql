// Description: PowerShell references saving a shortcut with a WebDAV icon path.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Icon resolution may trigger authentication to a remote system.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude managed shortcuts and verify destination ownership and outbound authentication.
// MITRE ATT&CK: T1187
// Enterprise visibility: Partial
// Related YARA-L rule: p2_webdav_shortcut_icon

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/CreateShortcut/i
| CommandLine=/\.lnk/i
| CommandLine=/IconLocation/i
| CommandLine=/@SSL/i
| CommandLine=/DavWWWRoot/i
| CommandLine=/\.Save\(/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
