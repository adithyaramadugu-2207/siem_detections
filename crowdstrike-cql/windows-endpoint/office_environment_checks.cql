// Description: Office starts PowerShell with hardware identity and virtualization checks.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1497.001
// Technique scope: System Checks (Partial)
// Rule name: Office starts PowerShell with hardware identity and virtualization checks
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_starts_powershell_with_hardware_identity_and_virtualization_checks
// Severity: MEDIUM
// Rationale: Execution could depend on whether a host appears virtualized.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Review asset inventory macros and confirm conditional behavior.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/Win32_ComputerSystem/i
| CommandLine=/Model/i
| CommandLine=/Manufacturer/i
| CommandLine=/Virtual/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
