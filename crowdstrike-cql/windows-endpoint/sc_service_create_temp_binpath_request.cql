// Description: Sc.exe requests service creation with a binary path argument containing temp. Confirm service registration and validate the executable path and permissions.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1543.003 Windows Service | TA0003 Persistence, TA0004 Privilege Escalation
// Technique scope: Windows Service (Direct)
// Rule name: Sc.exe requests service creation with a binary path argument containing temp
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, TargetProcessId
// Related YARA-L rule: sc_service_create_temp_binpath_request
// Severity: HIGH
// Rationale: A writable path can supply a privileged service executable.
// Kill chain: Installation | Windows | Direct
// Data: Windows process creation with full image, command line.
// False positives: Legacy update agents.
// Tuning: Confirm signer and service binary ownership before tuning.
// For process telemetry. Review arguments in the event details.

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])sc\.exe$/i
| CommandLine=/create .*binpath.*temp/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
