// Description: Recursive ACL change under Program Files references Everyone and full access.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Broad write rights can compromise executable integrity.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Review effective ACL and approved installer changes.
// MITRE ATT&CK: T1222.001
// Enterprise visibility: Partial
// Related YARA-L rule: p2_everyone_full_programs

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)icacls\.exe$/i
| CommandLine=/\/grant/i
| CommandLine=/Everyone:F/i
| CommandLine=/\/T/i
| CommandLine=/\\Program\s+Files/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
