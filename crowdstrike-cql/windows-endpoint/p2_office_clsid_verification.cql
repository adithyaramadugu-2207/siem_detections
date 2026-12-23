// Description: Office starts shell extension verification with a class identifier.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: An unusual caller can trigger a registered component outside normal shell activity.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Check trusted extensions and resolve the CLSID to the loaded component.
// MITRE ATT&CK: T1218.012
// Enterprise visibility: Partial
// Related YARA-L rule: p2_office_clsid_verification

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)verclsid\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/\/S/i
| CommandLine=/\/C/i
| CommandLine=/\{/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
