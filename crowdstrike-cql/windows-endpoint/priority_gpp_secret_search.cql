// Description: String search targets the legacy password attribute in SYSVOL policy XML.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A targeted search may reveal residual Group Policy credentials.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Check approved exposure scans and confirm whether policy files still contain the attribute.
// MITRE ATT&CK: T1552.006
// Enterprise visibility: Direct
// Related YARA-L rule: priority_gpp_secret_search

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)findstr\.exe$/i
| CommandLine=/cpassword/i
| CommandLine=/\\SYSVOL/i
| CommandLine=/\.xml\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
