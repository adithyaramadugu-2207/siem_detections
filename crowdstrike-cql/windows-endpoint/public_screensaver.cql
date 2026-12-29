// Description: Registry console points the screen saver at a public user directory.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1546.002
// Technique scope: Screensaver (Direct)
// Rule name: Registry console points the screen saver at a public user directory
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: registry_console_points_the_screen_saver_at_a_public_user_directory
// Severity: HIGH
// Rationale: A user-writable program can run after an idle period.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Verify corporate screen saver deployment and the signed binary.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\\Control\s+Panel\\Desktop/i
| CommandLine=/\/v\s+SCRNSAVE\.EXE/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/\\Users\\Public/i
| CommandLine=/\.scr\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
