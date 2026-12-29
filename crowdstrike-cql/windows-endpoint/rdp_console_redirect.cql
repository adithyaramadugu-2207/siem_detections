// Description: A numbered terminal session is redirected to the console.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1563.002
// Technique scope: RDP Hijacking (Partial)
// Rule name: Numbered terminal session is redirected to the console
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: numbered_terminal_session_is_redirected_to_the_console
// Severity: MEDIUM
// Rationale: A session switch can expose another user desktop.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Compare caller and session owner. Exclude approved kiosk recovery.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)tscon\.exe$/i
| CommandLine=/\/dest:console/i
| CommandLine=/\s[0-9]+\s/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
