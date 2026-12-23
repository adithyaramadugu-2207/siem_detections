// Description: Environment utility places a public user subdirectory first in the machine search path.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A writable directory can influence how later processes resolve executable names.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Check effective PATH order, directory ACLs and subsequent image resolution.
// MITRE ATT&CK: T1574.007
// Enterprise visibility: Partial
// Related YARA-L rule: audit_public_path_prepend

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)setx\.exe$/i
| CommandLine=/\sPATH\s+"?C:\\Users\\Public\\[^;"]+;/i
| CommandLine=/C:\\Users\\Public/i
| CommandLine=/\s+\/M/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
