// Description: PowerShell arguments request unattended removal of disk partition information.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1561.002
// Technique scope: Disk Structure Wipe (Direct)
// Rule name: PowerShell arguments request unattended removal of disk partition information
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_arguments_request_unattended_removal_of_disk_partition_information
// Severity: HIGH
// Rationale: The operation can make an entire volume inaccessible.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check provisioning authorization and verify disk state before declaring impact.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/Clear-Disk/i
| CommandLine=/-RemoveData/i
| CommandLine=/-Confirm:[$]false/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
