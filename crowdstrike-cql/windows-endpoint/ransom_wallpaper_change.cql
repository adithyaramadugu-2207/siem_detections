// Description: PowerShell references a decryption themed wallpaper change and desktop refresh.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1491.001
// Technique scope: Internal Defacement (Partial)
// Rule name: PowerShell references a decryption themed wallpaper change and desktop refresh
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_a_decryption_themed_wallpaper_change_and_desktop_refresh
// Severity: HIGH
// Rationale: A ransom notice may replace the user desktop.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude response drills and verify the image contents and effective desktop change.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/Set\-ItemProperty/i
| CommandLine=/Control Panel\\Desktop/i
| CommandLine=/WallPaper/i
| CommandLine=/decrypt/i
| CommandLine=/UpdatePerUserSystemParameters/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
