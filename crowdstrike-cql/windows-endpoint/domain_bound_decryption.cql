// Description: PowerShell references the user domain alongside key derivation and in-memory assembly loading.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1480.001
// Technique scope: Environmental Keying (Partial)
// Rule name: PowerShell references the user domain alongside key derivation and in-memory assembly loading
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_the_user_domain_alongside_key_derivation_and_in_memory_assembly_loading
// Severity: HIGH
// Rationale: A loader may bind payload decryption to a target domain.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude enterprise licensing and confirm the domain actually contributes to the decryption key.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/\x24env:USERDOMAIN/i
| CommandLine=/Rfc2898DeriveBytes/i
| CommandLine=/CreateDecryptor/i
| CommandLine=/TransformFinalBlock/i
| CommandLine=/Assembly\]::Load/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
