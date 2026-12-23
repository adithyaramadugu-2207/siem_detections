// Description: Silent screen capture targets temporary PNG storage.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Unattended capture can expose sensitive desktop content.
// Source: macos process creation with host, target image and arguments.
// Tuning: Verify capture permissions and approved support sessions.
// MITRE ATT&CK: T1113
// Enterprise visibility: Direct
// Related YARA-L rule: p2_silent_screen_capture

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)screencapture$/i
| CommandLine=/\s+-x\s+/i
| CommandLine=/\/tmp\//i
| CommandLine=/\.png/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
