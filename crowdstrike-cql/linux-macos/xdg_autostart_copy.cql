// Description: Linux copy references temporary storage and an XDG autostart entry.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1547.013
// Technique scope: XDG Autostart Entries (Partial)
// Rule name: Linux copy references temporary storage and an XDG autostart entry
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: linux_copy_references_temporary_storage_and_an_xdg_autostart_entry
// Severity: HIGH
// Rationale: User startup files can run on subsequent desktop logins.
// Source: Process creation with complete executable path, host and arguments.
// Tuning: Verify managed desktop provisioning and inspect the destination entry.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])cp$/i
| CommandLine=/\/tmp\//i
| CommandLine=/\.desktop/i
| CommandLine=/\/\.config\/autostart/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
