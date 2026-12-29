// Description: A Bash process explicitly references history clearing.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1070.003 Clear Command History | TA0005 Stealth
// Technique scope: Clear Command History (Direct)
// Rule name: Bash process explicitly references history clearing
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, TargetProcessId
// Related YARA-L rule: bash_process_explicitly_references_history_clearing
// Severity: MEDIUM
// Rationale: Loss of command evidence can mask follow-on collection.
// Kill chain: Actions on objectives | Linux | Direct
// Data: Linux process creation with full image, command line.
// False positives: Disposable CI environments.
// Tuning: Check interactive sessions and exclude only ephemeral build pools.
// For process telemetry. Review arguments in the event details.

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])bash$/i
| CommandLine=/history \-c/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
