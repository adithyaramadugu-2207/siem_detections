// Description: Management console receives a downloaded snap-in document.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: A console document can trigger unexpected active content.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check document origin and resulting child processes.
// MITRE ATT&CK: T1218.014
// Enterprise visibility: Partial
// Related YARA-L rule: p2_downloaded_console

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)mmc\.exe$/i
| CommandLine=/\\Downloads\\/i
| CommandLine=/\.msc/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
