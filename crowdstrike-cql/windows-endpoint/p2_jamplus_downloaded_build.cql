// Description: Jam receives a downloaded build definition through a file argument.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: A build tool may execute instructions from outside a trusted source tree.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Verify the executable is JamPlus and review approved developer builds.
// MITRE ATT&CK: T1127.003
// Enterprise visibility: Partial
// Related YARA-L rule: p2_jamplus_downloaded_build

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)jam\.exe$/i
| CommandLine=/\s+-f\s+/i
| CommandLine=/\\Downloads/i
| CommandLine=/\.jam/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
