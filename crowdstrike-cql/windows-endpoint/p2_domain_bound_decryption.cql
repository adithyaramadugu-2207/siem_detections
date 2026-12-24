// Description: PowerShell references the user domain alongside key derivation and in-memory assembly loading.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A loader may bind payload decryption to a target domain.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude enterprise licensing and confirm the domain actually contributes to the decryption key.
// MITRE ATT&CK: T1480.001
// Enterprise visibility: Partial
// Related YARA-L rule: p2_domain_bound_decryption

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/\x24env:USERDOMAIN/i
| CommandLine=/Rfc2898DeriveBytes/i
| CommandLine=/CreateDecryptor/i
| CommandLine=/TransformFinalBlock/i
| CommandLine=/Assembly\]::Load/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
