// Description: NLTest requests a comprehensive domain trust listing.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1482
// Technique scope: Domain Trust Discovery (Direct)
// Rule name: NLTest requests a comprehensive domain trust listing
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: nltest_requests_a_comprehensive_domain_trust_listing
// Severity: LOW
// Rationale: Trust inventory identifies potential movement paths.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Review help desk diagnostics and caller history.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)nltest\.exe$/i
| CommandLine=/\/domain_trusts/i
| CommandLine=/\/all_trusts/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
