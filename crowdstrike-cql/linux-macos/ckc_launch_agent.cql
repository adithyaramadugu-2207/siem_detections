// Description: Launchctl bootstraps a per-user launch agent.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: An agent can run again at user login.
// Kill chain: Installation | macOS | Direct
// MITRE ATT&CK: T1543.001 Launch Agent | TA0003 Persistence, TA0004 Privilege Escalation
// Data: macOS process creation with full image, command line.
// False positives: User application installation.
// Tuning: Scope exclusions to signed applications and expected plist paths.
// For process telemetry. Review arguments in the event details.

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])launchctl$/i
| CommandLine=/bootstrap.*\/Library\/LaunchAgents\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
