// Description: MSHTA launches with an HTTPS argument.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A signed system utility can proxy execution of remote script content.
// Kill chain: Exploitation | Windows | Direct
// MITRE ATT&CK: T1218.005 Mshta | TA0005 Stealth
// Data: Windows process creation with full image, command line.
// False positives: Legacy intranet help applications.
// Tuning: Allow verified internal application paths and trusted parents.
// For process telemetry. Review arguments in the event details.

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])mshta\.exe$/i
| CommandLine=/https:\/\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
