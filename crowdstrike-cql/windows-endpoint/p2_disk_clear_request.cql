// Description: PowerShell arguments request unattended removal of disk partition information.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: The operation can make an entire volume inaccessible.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check provisioning authorization and verify disk state before declaring impact.
// MITRE ATT&CK: T1561.002
// Enterprise visibility: Direct
// Related YARA-L rule: p2_disk_clear_request

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/Clear-Disk/i
| CommandLine=/-RemoveData/i
| CommandLine=/-Confirm:[$]false/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
