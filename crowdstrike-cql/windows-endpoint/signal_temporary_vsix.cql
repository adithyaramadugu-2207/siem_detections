// Description: VS Code requests a forced extension install from a temporary VSIX package.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Locally staged extensions can run under the developer identity.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Check enterprise extension deployment and verify the installed publisher.
// MITRE ATT&CK: T1176.002
// Enterprise visibility: Direct
// Related YARA-L rule: signal_temporary_vsix

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)code\.exe$/i
| CommandLine=/--install-extension/i
| CommandLine=/\\Temp\\/i
| CommandLine=/\.vsix\b/i
| CommandLine=/--force/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
