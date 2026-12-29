// Description: Office requests forced removal of a named scheduled task.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1070.009
// Technique scope: Clear Persistence (Partial)
// Rule name: Office requests forced removal of a named scheduled task
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_requests_forced_removal_of_a_named_scheduled_task
// Severity: HIGH
// Rationale: Task deletion may remove a previously established launch mechanism.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Correlate with prior task creation and exclude authorized automation.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)schtasks\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\/Delete/i
| CommandLine=/\/TN\s+/i
| CommandLine=/\/F/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
