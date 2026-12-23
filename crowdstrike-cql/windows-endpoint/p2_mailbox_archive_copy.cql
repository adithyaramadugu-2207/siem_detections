// Description: Robocopy references Outlook archives and public storage.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Mailbox exports may be staged outside the user profile.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Verify copy direction and approved migrations.
// MITRE ATT&CK: T1114.001
// Enterprise visibility: Partial
// Related YARA-L rule: p2_mailbox_archive_copy

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)robocopy\.exe$/i
| CommandLine=/\\Outlook/i
| CommandLine=/\\Users\\Public\\/i
| CommandLine=/\*\.pst/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
