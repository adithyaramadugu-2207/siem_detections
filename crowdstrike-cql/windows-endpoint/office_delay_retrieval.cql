// Description: Office starts PowerShell referencing both delay and remote retrieval.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1678
// Technique scope: Delay Execution (Partial)
// Rule name: Office starts PowerShell referencing both delay and remote retrieval
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_starts_powershell_referencing_both_delay_and_remote_retrieval
// Severity: HIGH
// Rationale: A delay can move external activity outside short observation windows.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Verify order and duration using timestamps and exclude signed retry workflows.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/Start-Sleep/i
| CommandLine=/DownloadString/i
| CommandLine=/https:\/\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
