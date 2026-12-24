// Description: PowerShell references USB partitions and executable copying alongside shortcut creation.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A shortcut may induce execution on another computer.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude approved media builders and verify writes and shortcut targets on the same USB volume.
// MITRE ATT&CK: T1091
// Enterprise visibility: Partial
// Related YARA-L rule: p2_usb_shortcut_replication

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/Get-Disk/i
| CommandLine=/BusType/i
| CommandLine=/USB/i
| CommandLine=/Get-Partition/i
| CommandLine=/DriveLetter/i
| CommandLine=/Copy-Item/i
| CommandLine=/\.exe/i
| CommandLine=/CreateShortcut/i
| CommandLine=/\.lnk/i
| CommandLine=/TargetPath/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
