// Description: RegAsm registers a public directory assembly with a codebase.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1218.009
// Technique scope: Regsvcs/Regasm (Direct)
// Rule name: RegAsm registers a public directory assembly with a codebase
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: regasm_registers_a_public_directory_assembly_with_a_codebase
// Severity: HIGH
// Rationale: Registration callbacks may run under an elevated identity.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check assembly signature and approved COM deployment.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)RegAsm\.exe$/i
| CommandLine=/\\Users\\Public\\/i
| CommandLine=/\.dll/i
| CommandLine=/\/codebase/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
