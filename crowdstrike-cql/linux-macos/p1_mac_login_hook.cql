// Description: Preferences utility writes a macOS login hook.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Legacy login hooks can provide recurring privileged execution.
// Source: Unix process creation with host, full executable path and original arguments.
// Tuning: Scope to systems supporting login hooks and verify device management jobs.
// MITRE ATT&CK: T1037.002
// Enterprise visibility: Direct
// Related YARA-L rule: p1_mac_login_hook

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)defaults$/i
| CommandLine=/\s+write\s+/i
| CommandLine=/com\.apple\.loginwindow/i
| CommandLine=/\s+LoginHook\s+/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
