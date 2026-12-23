// Description: Forfiles references encoded PowerShell in a command action.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A file selection utility can obscure script execution.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Inspect child telemetry and approved maintenance jobs.
// MITRE ATT&CK: T1202
// Enterprise visibility: Partial
// Related YARA-L rule: p2_forfiles_script_shell

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)forfiles\.exe$/i
| CommandLine=/\s+\/c\s+/i
| CommandLine=/powershell/i
| CommandLine=/-enc/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
