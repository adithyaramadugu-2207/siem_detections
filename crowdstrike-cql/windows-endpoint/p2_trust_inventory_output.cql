// Description: NLTest requests a comprehensive domain trust listing.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Trust inventory identifies potential movement paths.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Review help desk diagnostics and caller history.
// MITRE ATT&CK: T1482
// Enterprise visibility: Direct
// Related YARA-L rule: p2_trust_inventory_output

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)nltest\.exe$/i
| CommandLine=/\/domain_trusts/i
| CommandLine=/\/all_trusts/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
