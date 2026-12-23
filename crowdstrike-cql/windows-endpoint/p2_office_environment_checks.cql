// Description: Office starts PowerShell with hardware identity and virtualization checks.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Execution could depend on whether a host appears virtualized.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Review asset inventory macros and confirm conditional behavior.
// MITRE ATT&CK: T1497.001
// Enterprise visibility: Partial
// Related YARA-L rule: p2_office_environment_checks

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/Win32_ComputerSystem/i
| CommandLine=/Model/i
| CommandLine=/Manufacturer/i
| CommandLine=/Virtual/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
