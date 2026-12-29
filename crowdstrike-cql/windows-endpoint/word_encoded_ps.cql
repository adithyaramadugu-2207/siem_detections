// Description: Word launches PowerShell with an encoded command option.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1059.001 PowerShell | TA0002 Execution
// Technique scope: PowerShell (Direct)
// Rule name: Word launches PowerShell with an encoded command option
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: word_launches_powershell_with_an_encoded_command_option
// Severity: HIGH
// Rationale: Script execution from a document with obfuscated input is unusual.
// Kill chain: Exploitation | Windows | Direct
// Data: Windows process creation with full image, command line and parent image.
// False positives: Signed document automation.
// Tuning: Verify the parent signer and exclude only approved document workflows.
// For process telemetry. Review arguments in the event details.

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])powershell\.exe$/i
| ParentBaseFileName=/^winword\.exe$/i
| CommandLine=/ \-enc/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
