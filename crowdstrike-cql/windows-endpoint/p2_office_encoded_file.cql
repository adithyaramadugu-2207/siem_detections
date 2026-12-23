// Description: Office launches PowerShell referencing text decoding and a binary write in temporary storage.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A document may reconstruct an encoded file on disk.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Check the decoded file type and exclude approved document extraction.
// MITRE ATT&CK: T1027.013
// Enterprise visibility: Partial
// Related YARA-L rule: p2_office_encoded_file

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/ReadAllText/i
| CommandLine=/FromBase64String/i
| CommandLine=/WriteAllBytes/i
| CommandLine=/\\Temp/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
