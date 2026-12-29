// Description: Group Policy results are exported to public HTML storage.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1615
// Technique scope: Group Policy Discovery (Direct)
// Rule name: Group Policy results are exported to public HTML storage
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: group_policy_results_are_exported_to_public_html_storage
// Severity: MEDIUM
// Rationale: Policy details may become readable by other users.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Confirm help desk ticket and report ACL.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)gpresult\.exe$/i
| CommandLine=/\s+\/h\s+/i
| CommandLine=/\\Users\\Public\\/i
| CommandLine=/\.html/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
