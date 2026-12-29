// Description: PowerShell combines Defender path exclusion discovery with an executable download request.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1564.012
// Technique scope: File/Path Exclusions (Partial)
// Rule name: PowerShell combines Defender path exclusion discovery with an executable download request
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_combines_defender_path_exclusion_discovery_with_an_executable_download_request
// Severity: MEDIUM
// Rationale: The destination may exploit a preexisting scan exclusion.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude approved provisioning and compare the actual written path to effective exclusions.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/Get\-MpPreference/i
| CommandLine=/ExclusionPath/i
| CommandLine=/Invoke\-WebRequest/i
| CommandLine=/\-OutFile/i
| CommandLine=/\.exe/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
