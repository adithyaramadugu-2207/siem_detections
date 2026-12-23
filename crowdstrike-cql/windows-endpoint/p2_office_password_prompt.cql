// Description: Office starts PowerShell with a customized credential prompt.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: An unexpected prompt may collect credentials under a misleading pretext.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Confirm whether the prompt appeared and review signed integrations without collecting passwords.
// MITRE ATT&CK: T1056.002
// Enterprise visibility: Partial
// Related YARA-L rule: p2_office_password_prompt

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/Get-Credential/i
| CommandLine=/\s+-Message\s+/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
