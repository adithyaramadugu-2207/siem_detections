// Description: Office references Hyper-V machine state enumeration.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Virtual workload information can guide follow-on targeting.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Check the Hyper-V module, operator and authorized reporting.
// MITRE ATT&CK: T1673
// Enterprise visibility: Partial
// Related YARA-L rule: p2_office_hyperv_inventory

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/Get-VM\s+/i
| CommandLine=/Select-Object/i
| CommandLine=/State/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
