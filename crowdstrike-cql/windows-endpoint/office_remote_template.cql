// Description: Office starts PowerShell referencing a remote Word document template.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1221
// Technique scope: Template Injection (Partial)
// Rule name: Office starts PowerShell referencing a remote Word document template
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_starts_powershell_referencing_a_remote_word_document_template
// Severity: HIGH
// Rationale: A remote template can change document behavior after delivery.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Confirm the template assignment and check approved document management domains.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/Word\.Application/i
| CommandLine=/AttachedTemplate/i
| CommandLine=/https:\/\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
