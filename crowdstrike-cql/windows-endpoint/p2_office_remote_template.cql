// Description: Office starts PowerShell referencing a remote Word document template.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A remote template can change document behavior after delivery.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Confirm the template assignment and check approved document management domains.
// MITRE ATT&CK: T1221
// Enterprise visibility: Partial
// Related YARA-L rule: p2_office_remote_template

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/Word\.Application/i
| CommandLine=/AttachedTemplate/i
| CommandLine=/https:\/\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
