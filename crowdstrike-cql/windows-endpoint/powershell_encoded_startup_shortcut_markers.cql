// Description: PowerShell references saving a startup shortcut with encoded command arguments. Verify the resulting state and review the initiating process and user.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1547.009
// Technique scope: Shortcut Modification (Partial)
// Rule name: PowerShell references saving a startup shortcut with encoded command arguments
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_encoded_startup_shortcut_markers
// Severity: HIGH
// Rationale: The shortcut may run a program during future user sign-ins.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Inspect the saved link target and verify software deployment provenance.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/CreateShortcut/i
| CommandLine=/\\Start\s+Menu\\Programs\\Startup/i
| CommandLine=/\.lnk/i
| CommandLine=/\.TargetPath/i
| CommandLine=/\.Arguments/i
| CommandLine=/-EncodedCommand/i
| CommandLine=/\.Save\(\)/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
