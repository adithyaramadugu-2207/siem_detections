// Description: PowerShell combines USB disk and partition discovery with an archive copy request.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Archives may leave the host on removable media.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude backup workflows and verify USB bus type and destination writes before declaring exfiltration.
// MITRE ATT&CK: T1052.001
// Enterprise visibility: Partial
// Related YARA-L rule: p2_archive_to_removable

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
