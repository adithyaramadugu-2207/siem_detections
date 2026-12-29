// Description: PowerShell requests version two alongside hidden encoded execution.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1689
// Technique scope: Downgrade Attack (Partial)
// Rule name: PowerShell requests version two alongside hidden encoded execution
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, event_platform, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_requests_version_two_alongside_hidden_encoded_execution
// Severity: MEDIUM
// Rationale: A legacy engine request may reduce modern logging coverage.
// Source: Windows process creation with full image path, host and command line.
// Tuning: Check legacy automation and confirm actual engine startup and version.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 event_platform=Win
| ImageFileName=/(^|[\\\/])powershell\.exe$/i
| CommandLine=/-Version 2/i
| CommandLine=/-EncodedCommand/i
| CommandLine=/-WindowStyle Hidden/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
