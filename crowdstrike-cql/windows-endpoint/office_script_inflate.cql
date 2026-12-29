// Description: Office starts PowerShell referencing decoded compressed data and decompression.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1027.015
// Technique scope: Compression (Partial)
// Rule name: Office starts PowerShell referencing decoded compressed data and decompression
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_starts_powershell_referencing_decoded_compressed_data_and_decompression
// Severity: HIGH
// Rationale: An embedded payload may be expanded during document execution.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Check approved document integrations and inspect decoded content safely.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/GZipStream/i
| CommandLine=/FromBase64String/i
| CommandLine=/Decompress/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
