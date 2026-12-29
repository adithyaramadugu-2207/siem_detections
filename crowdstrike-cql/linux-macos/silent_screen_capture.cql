// Description: Silent screen capture targets temporary PNG storage.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1113
// Technique scope: Screen Capture (Direct)
// Rule name: Silent screen capture targets temporary PNG storage
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux or macOS
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: silent_screen_capture_targets_temporary_png_storage
// Severity: MEDIUM
// Rationale: Unattended capture can expose sensitive desktop content.
// Source: macos process creation with host, target image and arguments.
// Tuning: Verify capture permissions and approved support sessions.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)screencapture$/i
| CommandLine=/\s+-x\s+/i
| CommandLine=/\/tmp\//i
| CommandLine=/\.png/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
