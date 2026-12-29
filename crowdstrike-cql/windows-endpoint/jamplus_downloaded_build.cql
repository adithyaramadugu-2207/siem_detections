// Description: Jam receives a downloaded build definition through a file argument.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1127.003
// Technique scope: JamPlus (Partial)
// Rule name: Jam receives a downloaded build definition through a file argument
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: jam_receives_a_downloaded_build_definition_through_a_file_argument
// Severity: MEDIUM
// Rationale: A build tool may execute instructions from outside a trusted source tree.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Verify the executable is JamPlus and review approved developer builds.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)jam\.exe$/i
| CommandLine=/\s+-f\s+/i
| CommandLine=/\\Downloads/i
| CommandLine=/\.jam/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
