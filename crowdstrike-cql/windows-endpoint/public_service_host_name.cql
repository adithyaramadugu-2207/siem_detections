// Description: A copy command references a system service host name under the public profile.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1036.005
// Technique scope: Match Legitimate Resource Name or Location (Partial)
// Rule name: Copy command references a system service host name under the public profile
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: copy_command_references_a_system_service_host_name_under_the_public_profile
// Severity: HIGH
// Rationale: A trusted filename in a shared folder may conceal a substituted executable.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Verify the destination, signature and actual execution and exclude forensic copies.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)cmd\.exe$/i
| CommandLine=/\s+copy\s+/i
| CommandLine=/\\Users\\Public\\svchost\.exe/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
