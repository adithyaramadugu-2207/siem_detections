// Description: The macOS defaults utility requests a LoginHook write for loginwindow. Verify the preference was saved and inspect the referenced script.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1037.002
// Technique scope: Login Hook (Direct)
// Rule name: The macOS defaults utility requests a LoginHook write for loginwindow
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Unix
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: macos_defaults_loginhook_write_request
// Severity: HIGH
// Rationale: Legacy login hooks can provide recurring privileged execution.
// Source: Unix process creation with host, full executable path and original arguments.
// Tuning: Scope to systems supporting login hooks and verify device management jobs.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)defaults$/i
| CommandLine=/\s+write\s+/i
| CommandLine=/com\.apple\.loginwindow/i
| CommandLine=/\s+LoginHook\s+/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
