// Description: PowerShell references two zero width characters alongside decoding and dynamic execution.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1027.018
// Technique scope: Invisible Unicode (Partial)
// Rule name: PowerShell references two zero width characters alongside decoding and dynamic execution
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_two_zero_width_characters_alongside_decoding_and_dynamic_execution
// Severity: HIGH
// Rationale: A decoder may recover executable content hidden in text.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude encoding tests and verify character use and decoded script content.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/\[char\]0x200B/i
| CommandLine=/\[char\]0x200C/i
| CommandLine=/FromBase64String/i
| CommandLine=/Invoke\-Expression/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
