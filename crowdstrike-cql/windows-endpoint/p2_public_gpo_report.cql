// Description: Group Policy results are exported to public HTML storage.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Policy details may become readable by other users.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Confirm help desk ticket and report ACL.
// MITRE ATT&CK: T1615
// Enterprise visibility: Direct
// Related YARA-L rule: p2_public_gpo_report

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)gpresult\.exe$/i
| CommandLine=/\s+\/h\s+/i
| CommandLine=/\\Users\\Public\\/i
| CommandLine=/\.html/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
