// Description: Office references Hyper-V machine state enumeration.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1673
// Technique scope: Virtual Machine Discovery (Partial)
// Rule name: Office references Hyper-V machine state enumeration
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_references_hyper_v_machine_state_enumeration
// Severity: LOW
// Rationale: Virtual workload information can guide follow-on targeting.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Check the Hyper-V module, operator and authorized reporting.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/Get-VM\s+/i
| CommandLine=/Select-Object/i
| CommandLine=/State/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
