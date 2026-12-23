// Description: Office requests system information in CSV format.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: A document may gather machine and patch details.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Verify authorized asset reporting templates.
// MITRE ATT&CK: T1082
// Enterprise visibility: Direct
// Related YARA-L rule: p2_office_system_inventory

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)systeminfo\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+\/fo\s+csv/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
