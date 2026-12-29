// Description: Management console receives a downloaded snap-in document.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1218.014
// Technique scope: MMC (Partial)
// Rule name: Management console receives a downloaded snap-in document
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: management_console_receives_a_downloaded_snap_in_document
// Severity: MEDIUM
// Rationale: A console document can trigger unexpected active content.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check document origin and resulting child processes.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)mmc\.exe$/i
| CommandLine=/\\Downloads\\/i
| CommandLine=/\.msc/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
