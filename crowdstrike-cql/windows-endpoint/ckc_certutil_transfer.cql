// Description: Certificate utility references URL caching and an HTTPS source.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: The utility may transfer a second stage without a browser.
// Kill chain: Command and control | Windows | Direct
// MITRE ATT&CK: T1105 Ingress Tool Transfer | TA0011 Command and Control
// Data: Windows process creation with full image, command line.
// False positives: Certificate chain validation and administrative troubleshooting.
// Tuning: Review destinations against approved certificate authorities and verify written files.
// For process telemetry. Review arguments in the event details.

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])certutil\.exe$/i
| CommandLine=/\-urlcache.*https:\/\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
