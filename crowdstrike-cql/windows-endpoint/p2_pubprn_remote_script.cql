// Description: Printer publishing script references an HTTP script moniker.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A system script may process externally supplied code.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Review printing deployments and verify outbound activity.
// MITRE ATT&CK: T1216.001
// Enterprise visibility: Direct
// Related YARA-L rule: p2_pubprn_remote_script

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)cscript\.exe$/i
| CommandLine=/pubprn\.vbs/i
| CommandLine=/script:http/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
