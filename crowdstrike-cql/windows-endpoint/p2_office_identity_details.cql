// Description: Office requests detailed current identity and group information.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: A document may profile the current token.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Review identity-aware macros and follow-on processes.
// MITRE ATT&CK: T1033
// Enterprise visibility: Direct
// Related YARA-L rule: p2_office_identity_details

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)whoami\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+\/all/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
