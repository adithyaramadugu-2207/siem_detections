// Description: A copy command references a system service host name under the public profile.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A trusted filename in a shared folder may conceal a substituted executable.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Verify the destination, signature and actual execution and exclude forensic copies.
// MITRE ATT&CK: T1036.005
// Enterprise visibility: Partial
// Related YARA-L rule: p2_public_service_host_name

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)cmd\.exe$/i
| CommandLine=/\s+copy\s+/i
| CommandLine=/\\Users\\Public\\svchost\.exe/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
