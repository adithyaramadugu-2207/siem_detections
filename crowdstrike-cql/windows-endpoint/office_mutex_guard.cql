// Description: Office launches PowerShell referencing an existing mutex and an exit path.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1480.002
// Technique scope: Mutual Exclusion (Partial)
// Rule name: Office launches PowerShell referencing an existing mutex and an exit path
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_launches_powershell_referencing_an_existing_mutex_and_an_exit_path
// Severity: MEDIUM
// Rationale: A named object may gate execution on the presence of another instance.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Confirm the actual branch and exclude signed single-instance automation.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/Threading\.Mutex/i
| CommandLine=/OpenExisting/i
| CommandLine=/exit/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
