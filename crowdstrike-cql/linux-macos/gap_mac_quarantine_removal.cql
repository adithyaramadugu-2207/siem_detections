// Description: Extended attribute utility removes quarantine from a downloaded application.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: This can bypass the normal first-run security assessment.
// Source: Unix process creation with host, full executable path and original arguments.
// Tuning: Verify notarization and exclude approved developer workflows.
// MITRE ATT&CK: T1553.001
// Enterprise visibility: Direct
// Related YARA-L rule: gap_mac_quarantine_removal

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)xattr$/i
| CommandLine=/\s-d\s/i
| CommandLine=/com\.apple\.quarantine/i
| CommandLine=/\/Downloads\//i
| CommandLine=/\.app\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
