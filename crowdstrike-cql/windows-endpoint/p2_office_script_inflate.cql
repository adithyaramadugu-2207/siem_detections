// Description: Office starts PowerShell referencing decoded compressed data and decompression.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: An embedded payload may be expanded during document execution.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Check approved document integrations and inspect decoded content safely.
// MITRE ATT&CK: T1027.015
// Enterprise visibility: Partial
// Related YARA-L rule: p2_office_script_inflate

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/GZipStream/i
| CommandLine=/FromBase64String/i
| CommandLine=/Decompress/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
