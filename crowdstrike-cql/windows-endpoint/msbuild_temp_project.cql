// Description: MSBuild references a project under a temporary Windows path.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1127.001
// Technique scope: MSBuild (Partial)
// Rule name: MSBuild references a project under a temporary Windows path
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: msbuild_references_a_project_under_a_temporary_windows_path
// Severity: HIGH
// Rationale: Build tasks can execute content from writable locations.
// Source: Process creation with complete executable path, host and arguments.
// Tuning: Exclude approved build agents and inspect the complete project path.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])MSBuild\.exe$/i
| CommandLine=/\\Temp/i
| CommandLine=/\.proj/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
