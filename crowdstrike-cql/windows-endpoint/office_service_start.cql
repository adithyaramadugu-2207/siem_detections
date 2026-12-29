// Description: Office directly starts the service control utility with a start request.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1569.002
// Technique scope: Service Execution (Direct)
// Rule name: Office directly starts the service control utility with a start request
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_directly_starts_the_service_control_utility_with_a_start_request
// Severity: HIGH
// Rationale: Document-driven service execution is unusual on user workstations.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Verify service image, effective start and approved administrative add-ins.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)sc\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\s+start\s+/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
