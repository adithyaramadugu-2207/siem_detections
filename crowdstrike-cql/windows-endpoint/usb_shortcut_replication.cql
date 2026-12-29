// Description: PowerShell references USB partitions and executable copying alongside shortcut creation.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1091
// Technique scope: Replication Through Removable Media (Partial)
// Rule name: PowerShell references USB partitions and executable copying alongside shortcut creation
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_usb_partitions_and_executable_copying_alongside_shortcut_creation
// Severity: HIGH
// Rationale: A shortcut may induce execution on another computer.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude approved media builders and verify writes and shortcut targets on the same USB volume.
// Enterprise visibility: Partial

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
