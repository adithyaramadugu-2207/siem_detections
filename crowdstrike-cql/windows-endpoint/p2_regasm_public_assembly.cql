// Description: RegAsm registers a public directory assembly with a codebase.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Registration callbacks may run under an elevated identity.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check assembly signature and approved COM deployment.
// MITRE ATT&CK: T1218.009
// Enterprise visibility: Direct
// Related YARA-L rule: p2_regasm_public_assembly

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)RegAsm\.exe$/i
| CommandLine=/\\Users\\Public\\/i
| CommandLine=/\.dll/i
| CommandLine=/\/codebase/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
