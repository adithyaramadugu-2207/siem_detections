// Description: PowerShell references a decryption themed wallpaper change and desktop refresh.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A ransom notice may replace the user desktop.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude response drills and verify the image contents and effective desktop change.
// MITRE ATT&CK: T1491.001
// Enterprise visibility: Partial
// Related YARA-L rule: p2_ransom_wallpaper_change

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/Set\-ItemProperty/i
| CommandLine=/Control Panel\\Desktop/i
| CommandLine=/WallPaper/i
| CommandLine=/decrypt/i
| CommandLine=/UpdatePerUserSystemParameters/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
