// Description: WMIC references a remote HTTPS stylesheet.
// CVE: No specific CVE mapped
// Rule name: WMIC references a remote HTTPS stylesheet
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: wmic_references_a_remote_https_stylesheet
// Severity: HIGH
// Rationale: Remote transformation code may execute locally.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Verify successful retrieval and exclude approved reporting endpoints.
// MITRE ATT&CK: T1220
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)wmic\.exe$/i
| CommandLine=/\/format:https:\/\//i
| CommandLine=/\.xsl/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
