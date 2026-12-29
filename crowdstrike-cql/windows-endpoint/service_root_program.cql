// Description: Windows Service Control Manager launches Program.exe at the volume root.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1574.009
// Technique scope: Path Interception by Unquoted Path (Partial)
// Rule name: Windows Service Control Manager launches Program.exe at the volume root
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ParentBaseFileName, ImageFileName, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: windows_service_control_manager_launches_program_exe_at_the_volume_root
// Severity: HIGH
// Rationale: This path can be selected during resolution of an unquoted service executable.
// Source: Windows process creation with host, parent image, target image and arguments.
// Tuning: Verify the service ImagePath, original file location and binary signer. Confirm device volume mapping.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^services\.exe$/i
| ImageFileName=/^(?:C:|\\Device\\HarddiskVolume[0-9]+)\\Program\.exe$/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
