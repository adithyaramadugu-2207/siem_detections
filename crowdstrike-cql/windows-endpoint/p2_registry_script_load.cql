// Description: PowerShell references a user registry read, decoding and expression evaluation.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Registry-backed code can run without a script on disk.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Confirm registry value provenance and data flow in approved automation.
// MITRE ATT&CK: T1027.011
// Enterprise visibility: Partial
// Related YARA-L rule: p2_registry_script_load

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/Get-ItemProperty/i
| CommandLine=/HKCU:/i
| CommandLine=/FromBase64String/i
| CommandLine=/Invoke-Expression/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
