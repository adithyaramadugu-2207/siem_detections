// Description: Office starts shell extension verification with a class identifier.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1218.012
// Technique scope: Verclsid (Partial)
// Rule name: Office starts shell extension verification with a class identifier
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_starts_shell_extension_verification_with_a_class_identifier
// Severity: HIGH
// Rationale: An unusual caller can trigger a registered component outside normal shell activity.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Check trusted extensions and resolve the CLSID to the loaded component.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)verclsid\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\/S/i
| CommandLine=/\/C/i
| CommandLine=/\{/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
