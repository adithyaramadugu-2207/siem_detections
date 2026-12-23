// Description: Office launches PowerShell referencing an existing mutex and an exit path.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: A named object may gate execution on the presence of another instance.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Confirm the actual branch and exclude signed single-instance automation.
// MITRE ATT&CK: T1480.002
// Enterprise visibility: Partial
// Related YARA-L rule: p2_office_mutex_guard

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/Threading\.Mutex/i
| CommandLine=/OpenExisting/i
| CommandLine=/exit/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
