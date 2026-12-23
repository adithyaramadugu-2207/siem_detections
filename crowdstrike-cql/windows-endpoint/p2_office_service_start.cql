// Description: Office directly starts the service control utility with a start request.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Document-driven service execution is unusual on user workstations.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Verify service image, effective start and approved administrative add-ins.
// MITRE ATT&CK: T1569.002
// Enterprise visibility: Direct
// Related YARA-L rule: p2_office_service_start

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)sc\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+start\s+/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
