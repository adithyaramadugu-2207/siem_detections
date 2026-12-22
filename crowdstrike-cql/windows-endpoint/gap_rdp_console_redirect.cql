// Description: A numbered terminal session is redirected to the console.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: A session switch can expose another user desktop.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Compare caller and session owner. Exclude approved kiosk recovery.
// MITRE ATT&CK: T1563.002
// Enterprise visibility: Partial
// Related YARA-L rule: gap_rdp_console_redirect

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)tscon\.exe$/i
| CommandLine=/\/dest:console/i
| CommandLine=/\s[0-9]+\s/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
