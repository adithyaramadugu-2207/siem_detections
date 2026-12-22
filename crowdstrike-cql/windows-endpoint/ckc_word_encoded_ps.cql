// Description: Word launches PowerShell with an encoded command option.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Script execution from a document with obfuscated input is unusual.
// Kill chain: Exploitation | Windows | Direct
// MITRE ATT&CK: T1059.001 PowerShell | TA0002 Execution
// Data: Windows process creation with full image, command line and parent image.
// False positives: Signed document automation.
// Tuning: Verify the parent signer and exclude only approved document workflows.
// For process telemetry. Review arguments in the event details.

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])powershell\.exe$/i
| ParentBaseFileName=/^winword\.exe$/i
| CommandLine=/ \-enc/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
