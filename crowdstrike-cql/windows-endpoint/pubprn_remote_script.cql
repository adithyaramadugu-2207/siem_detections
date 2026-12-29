// Description: Printer publishing script references an HTTP script moniker.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1216.001
// Technique scope: PubPrn (Direct)
// Rule name: Printer publishing script references an HTTP script moniker
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: printer_publishing_script_references_an_http_script_moniker
// Severity: HIGH
// Rationale: A system script may process externally supplied code.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Review printing deployments and verify outbound activity.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)cscript\.exe$/i
| CommandLine=/pubprn\.vbs/i
| CommandLine=/script:http/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
