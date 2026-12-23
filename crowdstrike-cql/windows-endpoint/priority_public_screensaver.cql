// Description: Registry console points the screen saver at a public user directory.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A user-writable program can run after an idle period.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Verify corporate screen saver deployment and the signed binary.
// MITRE ATT&CK: T1546.002
// Enterprise visibility: Direct
// Related YARA-L rule: priority_public_screensaver

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\\Control\s+Panel\\Desktop/i
| CommandLine=/\/v\s+SCRNSAVE\.EXE/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/\\Users\\Public/i
| CommandLine=/\.scr\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
