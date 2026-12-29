// Description: Environment utility places a public user subdirectory first in the machine search path.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1574.007
// Technique scope: Path Interception by PATH Environment Variable (Partial)
// Rule name: Environment utility places a public user subdirectory first in the machine search path
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: environment_utility_places_a_public_user_subdirectory_first_in_the_machine_search_path
// Severity: HIGH
// Rationale: A writable directory can influence how later processes resolve executable names.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Check effective PATH order, directory ACLs and subsequent image resolution.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)setx\.exe$/i
| CommandLine=/\sPATH\s+"?C:\\Users\\Public\\[^;"]+;/i
| CommandLine=/C:\\Users\\Public/i
| CommandLine=/\s+\/M/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
