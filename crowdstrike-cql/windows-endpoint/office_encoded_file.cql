// Description: Office launches PowerShell referencing text decoding and a binary write in temporary storage.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1027.013
// Technique scope: Encrypted/Encoded File (Partial)
// Rule name: Office launches PowerShell referencing text decoding and a binary write in temporary storage
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_launches_powershell_referencing_text_decoding_and_a_binary_write_in_temporary_storage
// Severity: HIGH
// Rationale: A document may reconstruct an encoded file on disk.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Check the decoded file type and exclude approved document extraction.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/ReadAllText/i
| CommandLine=/FromBase64String/i
| CommandLine=/WriteAllBytes/i
| CommandLine=/\\Temp/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
