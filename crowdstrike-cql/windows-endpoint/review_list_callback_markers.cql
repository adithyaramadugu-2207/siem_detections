// Description: PowerShell references list view sorting messages alongside remote memory writing.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A foreign sort callback can execute inside the list owner.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check UI automation and trace the sort callback address to the remote write.
// MITRE ATT&CK: T1055.015
// Enterprise visibility: Partial
// Related YARA-L rule: review_list_callback_markers

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/SysListView32/i
| CommandLine=/LVM_SORTITEMS/i
| CommandLine=/::SendMessage/i
| CommandLine=/WriteProcessMemory/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
