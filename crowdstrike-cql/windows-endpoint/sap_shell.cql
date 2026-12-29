// Description: SAP starts a command interpreter referencing PowerShell.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1059.003 Windows Command Shell | TA0002 Execution
// Technique scope: Windows Command Shell (Direct)
// Rule name: SAP starts a command interpreter referencing PowerShell
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: sap_starts_a_command_interpreter_referencing_powershell
// Severity: HIGH
// Rationale: Chained interpreters under the service account can reach business data.
// Kill chain: Exploitation | SAP on Windows | Direct
// Data: SAP on Windows process creation with full image, command line and parent image.
// False positives: Approved application support wrappers.
// Tuning: Review signed support utilities and expected SAP instance baselines.
// For process telemetry. Review arguments in the event details.

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])cmd\.exe$/i
| ParentBaseFileName=/^sapstartsrv\.exe$/i
| CommandLine=/\/c.*powershell/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
