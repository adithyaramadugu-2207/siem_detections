// Description: Robocopy references Outlook archives and public storage.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1114.001
// Technique scope: Local Email Collection (Partial)
// Rule name: Robocopy references Outlook archives and public storage
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: robocopy_references_outlook_archives_and_public_storage
// Severity: HIGH
// Rationale: Mailbox exports may be staged outside the user profile.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Verify copy direction and approved migrations.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)robocopy\.exe$/i
| CommandLine=/\\Outlook/i
| CommandLine=/\\Users\\Public\\/i
| CommandLine=/\*\.pst/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
