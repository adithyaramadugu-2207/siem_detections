// Description: Office launches PowerShell referencing measured sleep duration.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1497.003
// Technique scope: Time Based Checks (Partial)
// Rule name: Office launches PowerShell referencing measured sleep duration
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_launches_powershell_referencing_measured_sleep_duration
// Severity: LOW
// Rationale: Elapsed time checks can identify accelerated analysis environments.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Verify conditional execution and exclude performance instrumentation.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/Stopwatch/i
| CommandLine=/Start-Sleep/i
| CommandLine=/ElapsedMilliseconds/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
