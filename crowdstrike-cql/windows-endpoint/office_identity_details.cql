// Description: Office requests detailed current identity and group information.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1033
// Technique scope: System Owner/User Discovery (Direct)
// Rule name: Office requests detailed current identity and group information
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_requests_detailed_current_identity_and_group_information
// Severity: MEDIUM
// Rationale: A document may profile the current token.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Review identity-aware macros and follow-on processes.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)whoami\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+\/all/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
