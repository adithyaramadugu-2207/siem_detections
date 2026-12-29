// Description: HTML Help opens an embedded topic in a downloaded archive.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1218.001
// Technique scope: Compiled HTML File (Partial)
// Rule name: HTML Help opens an embedded topic in a downloaded archive
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: html_help_opens_an_embedded_topic_in_a_downloaded_archive
// Severity: MEDIUM
// Rationale: Downloaded help content can trigger active behavior.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Inspect zone provenance and child processes before excluding vendor manuals.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)hh\.exe$/i
| CommandLine=/\\Downloads\\/i
| CommandLine=/\.chm::\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
