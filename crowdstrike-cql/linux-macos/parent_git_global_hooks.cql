// Description: Git references a global hooks directory under /tmp in a configuration command.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: A writable global hook location can redirect execution across repositories. Success remains unverified.
// MITRE ATT&CK: T1546
// Enterprise visibility: Partial
// Kill chain: Installation
// Data: Linux process launches with command line and parent image.
// False positives and tuning: Exclude approved development sandboxes. Verify the effective path and executable hooks.
// Reference: https://attack.mitre.org/techniques/T1546/

#event_simpleName=ProcessRollup2 event_platform=Lin
| ImageFileName=/(^|\/)git$/i
| CommandLine=/ config /i
| CommandLine=/ --global /i
| CommandLine=/ core\.hooksPath \/tmp\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
