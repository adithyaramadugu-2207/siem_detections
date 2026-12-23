// Description: Windows Service Control Manager launches Program.exe at the volume root.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: This path can be selected during resolution of an unquoted service executable.
// Source: Windows process creation with host, parent image, target image and arguments.
// Tuning: Verify the service ImagePath, original file location and binary signer. Confirm device volume mapping.
// MITRE ATT&CK: T1574.009
// Enterprise visibility: Partial
// Related YARA-L rule: review_service_root_program

#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^services\.exe$/i
| ImageFileName=/^(?:C:|\\Device\\HarddiskVolume[0-9]+)\\Program\.exe$/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
