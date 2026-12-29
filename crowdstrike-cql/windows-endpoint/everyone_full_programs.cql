// Description: Recursive ACL change under Program Files references Everyone and full access.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1222.001
// Technique scope: Windows Permissions (Partial)
// Rule name: Recursive ACL change under Program Files references Everyone and full access
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: recursive_acl_change_under_program_files_references_everyone_and_full_access
// Severity: HIGH
// Rationale: Broad write rights can compromise executable integrity.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Review effective ACL and approved installer changes.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)icacls\.exe$/i
| CommandLine=/\/grant/i
| CommandLine=/Everyone:F/i
| CommandLine=/\/T/i
| CommandLine=/\\Program\s+Files/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
