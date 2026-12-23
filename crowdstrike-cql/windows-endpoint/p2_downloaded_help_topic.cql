// Description: HTML Help opens an embedded topic in a downloaded archive.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Downloaded help content can trigger active behavior.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Inspect zone provenance and child processes before excluding vendor manuals.
// MITRE ATT&CK: T1218.001
// Enterprise visibility: Partial
// Related YARA-L rule: p2_downloaded_help_topic

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)hh\.exe$/i
| CommandLine=/\\Downloads\\/i
| CommandLine=/\.chm::\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
