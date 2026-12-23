// Description: Office requests forced removal of a named scheduled task.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Task deletion may remove a previously established launch mechanism.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Correlate with prior task creation and exclude authorized automation.
// MITRE ATT&CK: T1070.009
// Enterprise visibility: Partial
// Related YARA-L rule: p2_office_task_cleanup

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)schtasks\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\/Delete/i
| CommandLine=/\/TN\s+/i
| CommandLine=/\/F/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
