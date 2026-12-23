// Description: PowerShell saves a startup shortcut with encoded command arguments.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: The shortcut may run a program during future user sign-ins.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Inspect the saved link target and verify software deployment provenance.
// MITRE ATT&CK: T1547.009
// Enterprise visibility: Partial
// Related YARA-L rule: audit_startup_shortcut_shell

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
