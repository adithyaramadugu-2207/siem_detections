// Description: PowerShell combines USB disk and partition discovery with an archive copy request.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1052.001
// Technique scope: Exfiltration over USB (Partial)
// Rule name: PowerShell combines USB disk and partition discovery with an archive copy request
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_combines_usb_disk_and_partition_discovery_with_an_archive_copy_request
// Severity: MEDIUM
// Rationale: Archives may leave the host on removable media.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude backup workflows and verify USB bus type and destination writes before declaring exfiltration.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/Get\-Disk/i
| CommandLine=/BusType/i
| CommandLine=/USB/i
| CommandLine=/Get\-Partition/i
| CommandLine=/DriveLetter/i
| CommandLine=/Copy\-Item/i
| CommandLine=/\*\.zip/i
| CommandLine=/\-Destination/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
