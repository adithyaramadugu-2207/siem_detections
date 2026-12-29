// Description: A Bash command appends to an SSH authorized keys file.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1098.004 SSH Authorized Keys | TA0003 Persistence, TA0004 Privilege Escalation
// Technique scope: SSH Authorized Keys (Direct)
// Rule name: Bash command appends to an SSH authorized keys file
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, TargetProcessId
// Related YARA-L rule: bash_command_appends_to_an_ssh_authorized_keys_file
// Severity: HIGH
// Rationale: An added key may bypass account password rotation.
// Kill chain: Installation | Linux | Direct
// Data: Linux process creation with full image, command line.
// False positives: Infrastructure provisioning.
// Tuning: Verify key fingerprint and approved provisioning windows.
// For process telemetry. Review arguments in the event details.

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])bash$/i
| CommandLine=/>>.*authorized_keys/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
