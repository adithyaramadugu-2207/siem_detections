// Description: SQL Server starts PowerShell with an encoded command option.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1059.001 PowerShell | TA0002 Execution
// Technique scope: PowerShell (Direct)
// Rule name: SQL Server starts PowerShell with an encoded command option
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: sql_server_starts_powershell_with_an_encoded_command_option
// Severity: HIGH
// Rationale: Execution under a database service identity creates a high-impact pivot.
// Kill chain: Exploitation | SQL Server | Direct
// Data: SQL Server process creation with full image, command line and parent image.
// False positives: Database maintenance automation.
// Tuning: Verify SQL Agent ownership and approved job definitions.
// For process telemetry. Review arguments in the event details.

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])powershell\.exe$/i
| ParentBaseFileName=/^sqlservr\.exe$/i
| CommandLine=/ \-enc/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
