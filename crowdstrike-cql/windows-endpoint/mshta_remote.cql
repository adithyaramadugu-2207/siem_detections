// Description: MSHTA launches with an HTTPS argument.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1218.005 Mshta | TA0005 Stealth
// Technique scope: Mshta (Direct)
// Rule name: MSHTA launches with an HTTPS argument
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, TargetProcessId
// Related YARA-L rule: mshta_launches_with_an_https_argument
// Severity: HIGH
// Rationale: A signed system utility can proxy execution of remote script content.
// Kill chain: Exploitation | Windows | Direct
// Data: Windows process creation with full image, command line.
// False positives: Legacy intranet help applications.
// Tuning: Allow verified internal application paths and trusted parents.
// For process telemetry. Review arguments in the event details.

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])mshta\.exe$/i
| CommandLine=/https:\/\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
