// Description: A ClickOnce handler references a remote application manifest.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1127.002
// Technique scope: ClickOnce (Partial)
// Rule name: ClickOnce handler references a remote application manifest
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: clickonce_handler_references_a_remote_application_manifest
// Severity: HIGH
// Rationale: An external deployment manifest can trigger code execution.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Review enterprise publishing endpoints and verify the signer and installation result.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)rundll32\.exe$/i
| CommandLine=/dfshim/i
| CommandLine=/ShOpenVerbApplication/i
| CommandLine=/https:\/\//i
| CommandLine=/\.application/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
