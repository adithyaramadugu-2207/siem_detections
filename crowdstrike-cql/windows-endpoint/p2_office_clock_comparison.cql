// Description: Office launches PowerShell referencing measured sleep duration.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Elapsed time checks can identify accelerated analysis environments.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Verify conditional execution and exclude performance instrumentation.
// MITRE ATT&CK: T1497.003
// Enterprise visibility: Partial
// Related YARA-L rule: p2_office_clock_comparison

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/Stopwatch/i
| CommandLine=/Start-Sleep/i
| CommandLine=/ElapsedMilliseconds/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
