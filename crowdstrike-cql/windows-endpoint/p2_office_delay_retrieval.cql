// Description: Office starts PowerShell referencing both delay and remote retrieval.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A delay can move external activity outside short observation windows.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Verify order and duration using timestamps and exclude signed retry workflows.
// MITRE ATT&CK: T1678
// Enterprise visibility: Partial
// Related YARA-L rule: p2_office_delay_retrieval

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/Start-Sleep/i
| CommandLine=/DownloadString/i
| CommandLine=/https:\/\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
