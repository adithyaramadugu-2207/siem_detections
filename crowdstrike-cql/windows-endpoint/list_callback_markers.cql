// Description: PowerShell references list view sorting messages alongside remote memory writing.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1055.015
// Technique scope: ListPlanting (Partial)
// Rule name: PowerShell references list view sorting messages alongside remote memory writing
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_list_view_sorting_messages_alongside_remote_memory_writing
// Severity: HIGH
// Rationale: A foreign sort callback can execute inside the list owner.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check UI automation and trace the sort callback address to the remote write.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/SysListView32/i
| CommandLine=/LVM_SORTITEMS/i
| CommandLine=/::SendMessage/i
| CommandLine=/WriteProcessMemory/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
