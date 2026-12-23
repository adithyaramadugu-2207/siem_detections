// Description: WMIC references a remote HTTPS stylesheet.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Remote transformation code may execute locally.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Verify successful retrieval and exclude approved reporting endpoints.
// MITRE ATT&CK: T1220
// Enterprise visibility: Partial
// Related YARA-L rule: p2_wmic_remote_stylesheet

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)wmic\.exe$/i
| CommandLine=/\/format:https:\/\//i
| CommandLine=/\.xsl/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
