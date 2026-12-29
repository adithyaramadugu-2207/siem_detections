// Description: Git references a global hooks directory under /tmp in a configuration command.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1546
// Technique scope: Event Triggered Execution (Partial)
// Rule name: Git references a global hooks directory under /tmp in a configuration command
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, event_platform, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, TargetProcessId
// Related YARA-L rule: git_references_a_global_hooks_directory_under_tmp_in_a_configuration_command
// Severity: MEDIUM
// Rationale: A writable global hook location can redirect execution across repositories. Success remains unverified.
// Enterprise visibility: Partial
// Kill chain: Installation
// Data: Linux process launches with command line and parent image.
// False positives and tuning: Exclude approved development sandboxes. Verify the effective path and executable hooks.
// Reference: https://attack.mitre.org/techniques/T1546/

#event_simpleName=ProcessRollup2 event_platform=Lin
| ImageFileName=/(^|\/)git$/i
| CommandLine=/ --global /i
| CommandLine=/ config /i
| CommandLine=/ core\.hooksPath \/tmp\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
