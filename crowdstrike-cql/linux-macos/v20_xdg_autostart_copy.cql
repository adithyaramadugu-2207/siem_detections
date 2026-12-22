// Description: Linux copy references temporary storage and an XDG autostart entry.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: User startup files can run on subsequent desktop logins.
// Source: Process creation with complete executable path, host and arguments.
// Tuning: Verify managed desktop provisioning and inspect the destination entry.
// MITRE ATT&CK: T1547.013
// Enterprise visibility: Partial
// Related YARA-L rule: v20_xdg_autostart_copy

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])cp$/i
| CommandLine=/\/tmp\//i
| CommandLine=/\.desktop/i
| CommandLine=/\/\.config\/autostart/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
