// Description: Office starts PowerShell with a customized credential prompt.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1056.002
// Technique scope: GUI Input Capture (Partial)
// Rule name: Office starts PowerShell with a customized credential prompt
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_starts_powershell_with_a_customized_credential_prompt
// Severity: HIGH
// Rationale: An unexpected prompt may collect credentials under a misleading pretext.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Confirm whether the prompt appeared and review signed integrations without collecting passwords.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/Get-Credential/i
| CommandLine=/\s+-Message\s+/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
