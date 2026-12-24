// Description: PowerShell references two zero width characters alongside decoding and dynamic execution.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A decoder may recover executable content hidden in text.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude encoding tests and verify character use and decoded script content.
// MITRE ATT&CK: T1027.018
// Enterprise visibility: Partial
// Related YARA-L rule: p2_zero_width_decode

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/\[char\]0x200B/i
| CommandLine=/\[char\]0x200C/i
| CommandLine=/FromBase64String/i
| CommandLine=/Invoke\-Expression/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
