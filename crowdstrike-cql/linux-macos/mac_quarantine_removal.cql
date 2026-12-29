// Description: Extended attribute utility removes quarantine from a downloaded application.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1553.001
// Technique scope: Gatekeeper Bypass (Direct)
// Rule name: Extended attribute utility removes quarantine from a downloaded application
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Unix
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: extended_attribute_utility_removes_quarantine_from_a_downloaded_application
// Severity: MEDIUM
// Rationale: This can bypass the normal first-run security assessment.
// Source: Unix process creation with host, full executable path and original arguments.
// Tuning: Verify notarization and exclude approved developer workflows.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)xattr$/i
| CommandLine=/\s-d\s/i
| CommandLine=/com\.apple\.quarantine/i
| CommandLine=/\/Downloads\//i
| CommandLine=/\.app\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
