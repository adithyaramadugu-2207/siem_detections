// Description: String search targets the legacy password attribute in SYSVOL policy XML.
// CVE: No specific CVE mapped
// Rule name: String search targets the legacy password attribute in SYSVOL policy XML
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: string_search_targets_the_legacy_password_attribute_in_sysvol_policy_xml
// Severity: HIGH
// Rationale: A targeted search may reveal residual Group Policy credentials.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Check approved exposure scans and confirm whether policy files still contain the attribute.
// MITRE ATT&CK: T1552.006
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)findstr\.exe$/i
| CommandLine=/cpassword/i
| CommandLine=/\\SYSVOL/i
| CommandLine=/\.xml\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
